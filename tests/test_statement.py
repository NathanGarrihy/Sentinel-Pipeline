"""`sentinel statement`: what is signed about an image must be what the bundle says."""

import hashlib
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from sentinel.cli.main import app
from sentinel.core.bundler import build_bundle
from sentinel.core.pdr_factory import build_all_pdrs
from tests.helpers import NOTHING_DECLARED, TARGET_HASH, make_policy, make_scan_result

COMMIT = "0123456789abcdef0123456789abcdef01234567"
FINDING = '{"results": [{"check_id": "x", "path": "app.py", "extra": {"severity": "ERROR"}}]}'


def _bundle(folder: Path, stdout: str = '{"results": []}') -> Path:
    policy, results = make_policy(), [make_scan_result(stdout=stdout)]
    pdrs = build_all_pdrs(results, policy, TARGET_HASH, NOTHING_DECLARED)
    path = folder / "evidence.zip"
    build_bundle(results, pdrs, policy, NOTHING_DECLARED, MagicMock(), path, skip_signing=True)
    return path


def _run(bundle: Path, commit: str = COMMIT):
    return CliRunner().invoke(app, ["statement", str(bundle), "--commit", commit])


def test_it_says_what_the_bundle_says_in_one_line(tmp_path: Path) -> None:
    """One line, because a workflow hands it from job to job as an output."""
    bundle = _bundle(tmp_path)
    result = _run(bundle)
    assert result.exit_code == 0, result.output
    (line,) = result.stdout.splitlines()
    assert json.loads(line) == {
        "commit": COMMIT,
        "evidence_sha256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
        "verdict": "PASS",
        "policy_sha256": make_policy().sha256,
        "input_hash": TARGET_HASH[1],
        "input_hash_kind": TARGET_HASH[0],
    }


def test_a_gate_that_said_fail_is_not_kept_quiet(tmp_path: Path) -> None:
    result = _run(_bundle(tmp_path, FINDING))
    assert result.exit_code == 0
    assert json.loads(result.stdout)["verdict"] == "FAIL"


@pytest.mark.parametrize("commit", ["", "0123456", COMMIT.upper(), f"{COMMIT}\n", "main"])
def test_only_a_full_commit_id_will_do(tmp_path: Path, commit: str) -> None:
    result = _run(_bundle(tmp_path), commit)
    assert result.exit_code == 1
    assert result.stdout == ""


def test_a_damaged_or_missing_bundle_gets_no_statement(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    bundle.write_bytes(bundle.read_bytes().replace(b"PASS", b"FAIL").replace(b"PK", b"KP", 1))
    for path in (bundle, tmp_path / "none.zip"):
        result = _run(path)
        assert result.exit_code == 1
        assert result.stdout == ""
