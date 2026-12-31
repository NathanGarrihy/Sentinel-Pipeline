"""The per-file hash check in sentinel.core.verifier.

Runs in-process without any scanner or cosign. Attacks on the real CLI are in
tests/redteam/test_verify.py.
"""

import hashlib
import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from sentinel.core.bundler import build_bundle
from sentinel.core.executor import make_result
from sentinel.core.pdr_factory import build_all_pdrs, build_pdr
from sentinel.core.verifier import (
    BundleError,
    Contents,
    check_contents,
    check_signature,
    read_bundle,
    why_stale,
)
from sentinel.models.pdr import Decision
from tests.helpers import (
    NOTHING_DECLARED,
    SIGNATURE,
    TARGET_HASH,
    make_policy,
    make_scan_result,
)

RECORD = "pdr/pdr-semgrep.json"
LISTED = [
    RECORD,
    "policy/sentinel.yaml",
    "raw/inventory.json",
    "raw/semgrep-output.json",
    "raw/semgrep-stderr.txt",
]


@pytest.fixture()
def files(tmp_path: Path) -> dict[str, bytes]:
    """The contents of an intact, unsigned bundle."""
    policy, results = make_policy(), [make_scan_result()]
    pdrs = build_all_pdrs(results, policy, TARGET_HASH, NOTHING_DECLARED)
    path = tmp_path / "evidence.zip"
    build_bundle(results, pdrs, policy, NOTHING_DECLARED, MagicMock(), path, skip_signing=True)
    return read_bundle(path)


def test_intact_bundle_passes(files: dict[str, bytes]) -> None:
    check_contents(files)
    assert sorted(json.loads(files["manifest.json"])["files"]) == LISTED


def test_backdated_record_is_rejected(files: dict[str, bytes]) -> None:
    """Judging again can't notice this: it takes the time from the record. Only the hash can."""
    record = json.loads(files[RECORD])
    record["timestamp"] = "2020-01-01T00:00:00Z"
    files[RECORD] = json.dumps(record).encode()
    with pytest.raises(BundleError):
        check_contents(files)


@pytest.mark.parametrize("name", LISTED)
def test_hash_check_covers_every_listed_file(files: dict[str, bytes], name: str) -> None:
    files[name] += b"\n"
    with pytest.raises(BundleError, match=f"^{name} was changed"):
        check_contents(files)


@pytest.mark.parametrize(
    ("said", "shown"),
    [
        ("short reason", "short reason"),
        ("Error: " + "x" * 500 + "\nmain.go:74: the cause", "main.go:74: the cause"),
        ("y" * 500, "..." + "y" * 400),
        (
            "Flag --insecure-ignore-tlog has been deprecated, replace it\n"
            "WARNING: Skipping tlog verification is an insecure practice.\n"
            "Error: no signatures found\n"
            "error during command execution: no signatures found\n",
            "no signatures found",
        ),
    ],
    ids=["short", "long", "one-line", "cosign-3.1.7"],
)
def test_a_signature_error_is_short_but_not_cut_inside_a_line(said: str, shown: str) -> None:
    executor = MagicMock()
    executor.execute.return_value = make_result(b"", said.encode(), 1)
    files = {"manifest.json": b"{}", "signature.cosign-bundle.json": SIGNATURE.encode()}
    with pytest.raises(BundleError) as error:
        check_signature(files, executor, ["--key", "k"])
    assert str(error.value) == f"the signature does not hold: {shown}"


def _reseal(files: dict[str, bytes], name: str) -> None:
    """Make the manifest agree with a changed file, as a forger without the key could."""
    manifest = json.loads(files["manifest.json"])
    manifest["files"][name] = hashlib.sha256(files[name]).hexdigest()
    files["manifest.json"] = json.dumps(manifest).encode()


@pytest.mark.parametrize("change", [{"kind": "other"}, {"source_files": "many"}, {"extra": 1}])
def test_an_inventory_that_does_not_fit_is_rejected(
    files: dict[str, bytes], change: dict[str, object]
) -> None:
    files["raw/inventory.json"] = json.dumps(
        json.loads(files["raw/inventory.json"]) | change
    ).encode()
    _reseal(files, "raw/inventory.json")
    with pytest.raises(BundleError, match="inventory"):
        check_contents(files)


def test_a_bundle_without_inventory_is_rejected(files: dict[str, bytes]) -> None:
    del files["raw/inventory.json"]
    manifest = json.loads(files["manifest.json"])
    del manifest["files"]["raw/inventory.json"]
    files["manifest.json"] = json.dumps(manifest).encode()
    with pytest.raises(BundleError, match="inventory.json is missing"):
        check_contents(files)


def test_an_older_format_is_refused_with_advice(files: dict[str, bytes]) -> None:
    manifest = json.loads(files["manifest.json"]) | {"schema_version": "2"}
    files["manifest.json"] = json.dumps(manifest).encode()
    with pytest.raises(BundleError, match="Use the Sentinel version that wrote it"):
        check_contents(files)


NOON = datetime(2027, 3, 10, 12, tzinfo=UTC)
RISK = """
accepted_risks:
  - {id: x, package: app.py, reason: r, approver: Jane, expires: 2027-03-12}
"""


def _decided(at: datetime, required: bool = True) -> Contents:
    """What a bundle says that rests on RISK."""
    policy = make_policy(RISK)
    finding = '{"results": [{"check_id": "x", "path": "app.py"}]}'
    pdr = build_pdr(make_scan_result(stdout=finding), policy, TARGET_HASH, NOTHING_DECLARED, at)
    assert pdr.decision is Decision.WARNING_ACCEPTED
    return Contents(
        verdict=pdr.decision,
        policy_sha256=policy.sha256,
        pdrs=(pdr,),
        inventory=NOTHING_DECLARED,
        required=frozenset({"semgrep"} if required else ()),
    )


@pytest.mark.parametrize(
    ("days_later", "max_age", "reason"),
    [
        (0, 1, None),
        (1, 1, None),
        (1.01, 1, "1 days ago, on 2027-03-10"),
        (2, 30, None),  # 12 March, the last day of the acceptance
        (3, 30, "accepted by Jane until 2027-03-12"),
        (-0.003, 1, None),  # a clock 4 minutes ahead
        (-1, 1, "in the future"),
    ],
)
def test_why_stale(days_later: float, max_age: int, reason: str | None) -> None:
    found = why_stale(_decided(NOON), max_age, NOON + timedelta(days=days_later))
    assert found is None if reason is None else reason in (found or "")


def test_an_expired_acceptance_of_an_advisory_scanner_does_not_count() -> None:
    assert why_stale(_decided(NOON, required=False), 30, NOON + timedelta(days=9)) is None


def test_the_day_is_the_day_in_utc() -> None:
    """As in `judge`: at 00:30 in Zurich on the 13th it is still the 12th in UTC."""
    zurich = datetime.fromisoformat("2027-03-13T00:30:00+01:00")
    assert zurich.date() == date(2027, 3, 13)
    assert why_stale(_decided(NOON), 30, zurich) is None
