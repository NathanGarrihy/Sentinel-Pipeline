"""Tests for sentinel.core.bundler.

Covers bundle structure, manifest hash correctness, all signing paths
(success / failure / skipped), and atomic write behaviour.
"""

import hashlib
import json
import zipfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from sentinel.core.bundler import BundleResult, build_bundle, checked_signature
from sentinel.core.executor import make_result
from sentinel.core.pdr_factory import build_all_pdrs
from sentinel.models.execution import ExecutionResult
from tests.helpers import (
    NOTHING_DECLARED,
    SIGNATURE,
    TARGET_HASH,
    make_policy,
    make_scan_result,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build(path: Path, executor: MagicMock, *results, policy_version="1.0.0", **options):
    """Judge the results with a default policy and bundle them."""
    results = list(results) or [make_scan_result()]
    names = tuple(r.scanner_name for r in results)
    policy = make_policy(scanners=names, policy_version=policy_version)
    pdrs = build_all_pdrs(results, policy, TARGET_HASH, NOTHING_DECLARED)
    return build_bundle(results, pdrs, policy, NOTHING_DECLARED, executor, path, **options)


def _mock_cosign_executor(exit_code: int = 0, stderr: str = "") -> MagicMock:
    """Return a mock executor that simulates a cosign sign-blob call.

    On success (exit_code=0) it writes a dummy file at the path given by
    --bundle, exactly as the real cosign binary would.
    """
    def _side_effect(command: list[str]) -> ExecutionResult:
        if exit_code == 0:
            # Write the dummy signature file so the bundler can zip it
            try:
                sig_path = Path(command[command.index("--bundle") + 1])
                sig_path.write_text(SIGNATURE, encoding="utf-8")
            except (ValueError, IndexError):
                pass
        return make_result(b"", stderr.encode(), exit_code)

    executor = MagicMock()
    executor.execute.side_effect = _side_effect
    return executor


def _zip_names(path: Path) -> set[str]:
    with zipfile.ZipFile(path) as zf:
        return set(zf.namelist())


def _zip_json(path: Path, member: str) -> dict:
    with zipfile.ZipFile(path) as zf:
        return json.loads(zf.read(member))


# ---------------------------------------------------------------------------
# Bundle structure
# ---------------------------------------------------------------------------

class TestBundleStructure:
    def test_required_files_present(self, tmp_path: Path) -> None:
        result = _build(tmp_path / "evidence.zip", _mock_cosign_executor())
        names = _zip_names(result.path)
        assert "manifest.json" in names
        assert "signing_status.json" in names
        assert "raw/semgrep-output.json" in names
        assert "pdr/pdr-semgrep.json" in names

    def test_multiple_scanners_all_files_present(self, tmp_path: Path) -> None:
        result = _build(
            tmp_path / "evidence.zip", _mock_cosign_executor(),
            make_scan_result("semgrep"), make_scan_result("trivy"),
        )

        names = _zip_names(result.path)
        for expected in [
            "raw/semgrep-output.json", "raw/trivy-output.json",
            "pdr/pdr-semgrep.json", "pdr/pdr-trivy.json",
        ]:
            assert expected in names

    def test_raw_file_content_matches_scanner_stdout(self, tmp_path: Path) -> None:
        raw = '{"results": [{"check_id": "sql-injection"}]}'
        result = _build(
            tmp_path / "evidence.zip", _mock_cosign_executor(), make_scan_result(stdout=raw)
        )
        with zipfile.ZipFile(result.path) as zf:
            assert zf.read("raw/semgrep-output.json").decode() == raw

    def test_empty_stdout_writes_empty_raw_file(self, tmp_path: Path) -> None:
        """Crashed scanner (no output) must still produce its evidence_path entry."""
        result = _build(
            tmp_path / "evidence.zip", _mock_cosign_executor(),
            make_scan_result(stdout="", exit_code=1),
        )
        with zipfile.ZipFile(result.path) as zf:
            assert zf.read("raw/semgrep-output.json") == b""


# ---------------------------------------------------------------------------
# Manifest correctness
# ---------------------------------------------------------------------------

class TestManifest:
    def test_contains_policy_version(self, tmp_path: Path) -> None:
        result = _build(
            tmp_path / "evidence.zip", _mock_cosign_executor(), policy_version="2.3.1"
        )
        assert _zip_json(result.path, "manifest.json")["policy_version"] == "2.3.1"

    def test_hashes_verify_against_zip_contents(self, tmp_path: Path) -> None:
        """SHA-256 entries in manifest must match the actual bytes in the zip, raw/ included."""
        result = _build(tmp_path / "evidence.zip", _mock_cosign_executor())
        manifest = _zip_json(result.path, "manifest.json")
        with zipfile.ZipFile(result.path) as zf:
            unlisted = set(zf.namelist()) - set(manifest["files"])
            assert unlisted == {
                "manifest.json", "signing_status.json", "signature.cosign-bundle.json"
            }
            for path, expected_hash in manifest["files"].items():
                actual = hashlib.sha256(zf.read(path)).hexdigest()
                assert actual == expected_hash

    def test_contains_timestamp(self, tmp_path: Path) -> None:
        result = _build(tmp_path / "evidence.zip", _mock_cosign_executor())
        manifest = _zip_json(result.path, "manifest.json")
        assert "timestamp" in manifest
        assert manifest["timestamp"]  # non-empty string


# ---------------------------------------------------------------------------
# Signing paths
# ---------------------------------------------------------------------------

class TestSigning:
    def test_success_returns_signed_status(self, tmp_path: Path) -> None:
        result = _build(tmp_path / "evidence.zip", _mock_cosign_executor(exit_code=0))
        assert result.signing_status == "signed"
        assert result.signing_error is None

    def test_success_includes_sig_in_zip(self, tmp_path: Path) -> None:
        result = _build(tmp_path / "evidence.zip", _mock_cosign_executor(exit_code=0))
        assert "signature.cosign-bundle.json" in _zip_names(result.path)

    def test_exit_0_without_a_signature_is_a_failure(self, tmp_path: Path) -> None:
        executor = MagicMock()
        executor.execute.return_value = make_result(b"", b"", 0)
        result = _build(tmp_path / "evidence.zip", executor)
        assert result.signing_status == "failed"
        assert "no signature" in (result.signing_error or "")

    @pytest.mark.parametrize(
        "written",
        [
            b"MEUCIQ==",
            b"[]",
            b"[" * 100_000,
            b'{"base64Signature": "MEUC", "cert": "LS0t"}',
            SIGNATURE.replace("{", '{"CERT": "LS0t", ', 1).encode(),
            SIGNATURE.replace("messageSignature", "dsseEnvelope").encode(),
            b'{"mediaType": "v0.3", "verificationMaterial": {}}',
        ],
        ids=["bare", "list", "deep", "old", "old-key-added", "statement", "part-missing"],
    )
    def test_only_the_format_of_cosign_3_counts(self, written: bytes) -> None:
        with pytest.raises(ValueError, match="not in the format of cosign 3"):
            checked_signature(written)

    def test_cosign_reads_a_signature_as_sentinel_did(self) -> None:
        """Two programs could each take another one of two parts with the same name."""
        twice = SIGNATURE.replace("}}", '}, "messageSignature": {"signature": "é"}}')
        assert checked_signature(twice.encode()) == (
            b'{"mediaType": "v0.3", "verificationMaterial": {}, '
            b'"messageSignature": {"signature": "\\u00e9"}}'
        )

    def test_failure_returns_failed_status(self, tmp_path: Path) -> None:
        executor = _mock_cosign_executor(exit_code=1, stderr="OIDC token not available")
        result = _build(tmp_path / "evidence.zip", executor)
        assert result.signing_status == "failed"
        assert "OIDC token not available" in (result.signing_error or "")

    def test_failure_still_writes_bundle(self, tmp_path: Path) -> None:
        """Bundle must be written even when cosign fails."""
        executor = _mock_cosign_executor(exit_code=1, stderr="err")
        result = _build(tmp_path / "evidence.zip", executor)
        assert result.path.exists()
        assert "manifest.json" in _zip_names(result.path)

    def test_failure_no_sig_in_zip(self, tmp_path: Path) -> None:
        result = _build(tmp_path / "evidence.zip", _mock_cosign_executor(exit_code=1))
        assert "signature.cosign-bundle.json" not in _zip_names(result.path)

    def test_failure_fallback_error_mentions_exit_code(self, tmp_path: Path) -> None:
        """When cosign stderr is empty, signing_error must still mention the exit code."""
        result = _build(tmp_path / "evidence.zip", _mock_cosign_executor(exit_code=2, stderr=""))
        assert result.signing_error is not None
        assert "2" in result.signing_error

    def test_signing_with_a_key_uploads_nothing(self, tmp_path: Path) -> None:
        """Cosign 3 refuses --tlog-upload=false. A configuration without services does the same."""
        configs = []

        def sign(command: list[str]) -> ExecutionResult:
            config = Path(command[command.index("--signing-config") + 1])
            configs.append(json.loads(config.read_text(encoding="utf-8")))
            Path(command[command.index("--bundle") + 1]).write_text(SIGNATURE, encoding="utf-8")
            return make_result(b"", b"", 0)

        executor = MagicMock()
        executor.execute.side_effect = sign
        result = _build(tmp_path / "evidence.zip", executor, signing_key=tmp_path / "cosign.key")
        assert result.signing_status == "signed"
        assert configs == [
            {"mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json"}
        ]

    def test_skip_signing_returns_skipped_status(self, tmp_path: Path) -> None:
        result = _build(tmp_path / "evidence.zip", MagicMock(), skip_signing=True)
        assert result.signing_status == "skipped"
        assert result.signing_error is None

    def test_skip_signing_does_not_invoke_executor(self, tmp_path: Path) -> None:
        executor = MagicMock()
        _build(tmp_path / "evidence.zip", executor, skip_signing=True)
        executor.execute.assert_not_called()

    def test_skip_signing_no_sig_in_zip(self, tmp_path: Path) -> None:
        result = _build(tmp_path / "evidence.zip", MagicMock(), skip_signing=True)
        assert "signature.cosign-bundle.json" not in _zip_names(result.path)

    @pytest.mark.parametrize("skip,exit_code", [(True, 0), (False, 0), (False, 1)])
    def test_signing_status_json_always_present(
        self, tmp_path: Path, skip: bool, exit_code: int
    ) -> None:
        """signing_status.json must appear in the zip for every signing outcome."""
        out = tmp_path / f"evidence_{skip}_{exit_code}.zip"
        result = _build(out, _mock_cosign_executor(exit_code), skip_signing=skip)
        assert "signing_status.json" in _zip_names(result.path)


# ---------------------------------------------------------------------------
# Atomic write
# ---------------------------------------------------------------------------

class TestAtomicWrite:
    def test_output_written_to_correct_path(self, tmp_path: Path) -> None:
        out = tmp_path / "my-evidence.zip"
        result = _build(out, _mock_cosign_executor())
        assert result.path == out
        assert out.exists()

    def test_tmp_file_not_left_behind(self, tmp_path: Path) -> None:
        out = tmp_path / "evidence.zip"
        _build(out, _mock_cosign_executor())
        assert not (tmp_path / "evidence.tmp").exists()

    def test_bundle_result_is_frozen(self) -> None:
        result = BundleResult(path=Path("evidence.zip"), signing_status="signed")
        with pytest.raises((AttributeError, TypeError)):
            result.path = Path("other.zip")  # type: ignore[misc]
