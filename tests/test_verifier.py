"""The per-file hash check in sentinel.core.verifier.

Runs in-process without any scanner or cosign. Attacks on the real CLI are in
tests/redteam/test_verify.py.
"""

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from sentinel.core.bundler import build_bundle
from sentinel.core.pdr_factory import build_all_pdrs
from sentinel.core.verifier import BundleError, check_contents, read_bundle
from tests.helpers import TARGET_HASH, make_policy, make_scan_result

RECORD = "pdr/pdr-semgrep.json"
LISTED = [
    RECORD,
    "policy/sentinel.yaml",
    "raw/semgrep-output.json",
    "raw/semgrep-stderr.txt",
]


@pytest.fixture()
def files(tmp_path: Path) -> dict[str, bytes]:
    """The contents of an intact, unsigned bundle."""
    policy, results = make_policy(), [make_scan_result()]
    pdrs = build_all_pdrs(results, policy, TARGET_HASH)
    path = tmp_path / "evidence.zip"
    build_bundle(results, pdrs, policy, MagicMock(), path, skip_signing=True)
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
