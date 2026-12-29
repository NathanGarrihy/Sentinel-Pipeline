"""When something goes wrong the gate must still close and leave a true record behind.

A crash also "blocks", but it leaves no bundle, so nobody can tell a broken scanner from a
bad release, and an older bundle at the same path is taken for this run's evidence.
"""

import json

import pytest

from tests.redteam.conftest import Gate, Outcome, trivy_report, trivy_vuln


def assert_recorded_failure(outcome: Outcome) -> None:
    assert outcome.blocked
    assert not outcome.crashed, outcome.output[-600:]
    assert [p["decision"] for p in outcome.pdrs().values()] == ["FAIL"]


@pytest.mark.parametrize(
    "stdout",
    [
        b"null",
        b"[]",
        b'"text"',
        b'{"Results": [null]}',
        b"[" * 200_000,
        b'{"Results": [], "x": ' + b"9" * 5000 + b"}",
        b'{"Results": [], "x": "\xff\xfe"}',
    ],
    ids=["null", "list", "string", "null-result", "deep-nesting", "huge-number", "not-utf8"],
)
def test_hostile_scanner_output_becomes_a_fail_record(gate: Gate, stdout: bytes) -> None:
    gate.configure("trivy")
    gate.tool("trivy", stdout)
    assert_recorded_failure(gate.scan())


@pytest.mark.parametrize(
    ("tool", "report"),
    [
        ("trivy", trivy_report(trivy_vuln(VendorIDs=5))),
        ("trivy", trivy_report(trivy_vuln(PkgIdentifier="x"))),
        ("trivy", trivy_report(trivy_vuln(VulnerabilityID=["x"], PkgName={"a": 1}))),
        ("semgrep", {"results": [], "errors": [{"level": "error", "type": []}]}),
        ("semgrep", {"results": [{"extra": None}], "errors": []}),
        ("checkov", {"results": {"failed_checks": [{"file_path": 5}]}}),
    ],
)
def test_odd_types_deep_in_a_report_become_a_fail_record(
    gate: Gate, tool: str, report: dict
) -> None:
    gate.configure(tool)
    gate.tool(tool, report)
    assert_recorded_failure(gate.scan())


def test_square_brackets_in_scanner_errors_do_not_crash_the_report(gate: Gate) -> None:
    """Rich reads `[/path]` as markup; the crash came before the bundle was written."""
    gate.configure("trivy")
    gate.tool("trivy", trivy_report(trivy_vuln()), exit_code=1, stderr="cannot read [/srv/app]")
    assert_recorded_failure(gate.scan())


def test_missing_scanner_becomes_a_fail_record(gate: Gate) -> None:
    gate.configure("trivy")
    (gate.tools / "trivy").unlink()
    assert_recorded_failure(gate.scan(pre=("--skip-preflight",)))


def test_missing_optional_scanner_does_not_lose_the_other_evidence(gate: Gate) -> None:
    gate.configure("trivy", "checkov")
    gate.config["scanners"][1]["required"] = False
    gate.write_config()
    (gate.tools / "checkov").unlink()
    outcome = gate.scan()
    assert not outcome.crashed
    assert any("trivy" in name for name in outcome.pdrs())


def test_failed_run_does_not_leave_an_older_bundle_in_place(gate: Gate) -> None:
    """CI uploads whatever is at the output path, so a stale or planted file becomes evidence."""
    gate.configure("trivy")
    gate.config["scanners"][0]["command"] = []  # invalid config: the run stops before scanning
    gate.write_config()
    planted = gate.root / "evidence.zip"
    planted.write_text("PLANTED")
    outcome = gate.scan()
    assert outcome.blocked
    assert not planted.exists() or planted.read_bytes() != b"PLANTED"


def test_neighbouring_tmp_file_is_not_destroyed(gate: Gate) -> None:
    """evidence.zip was staged as evidence.tmp, over whatever already had that name."""
    gate.configure("trivy")
    mine = gate.project / "evidence.tmp"
    mine.write_text("mine")
    gate.scan(output="evidence.zip")
    assert mine.exists()
    assert mine.read_text() == "mine"


def test_planted_symlink_is_not_written_through(gate: Gate) -> None:
    """A branch can commit `evidence.tmp -> ~/.bashrc`; the bundle must not land there."""
    gate.configure("trivy")
    victim = gate.root / "victim"
    victim.write_text("precious")
    (gate.project / "evidence.tmp").symlink_to(victim)
    gate.scan(output="evidence.zip")
    assert victim.read_text() == "precious"
    assert not (gate.project / "evidence.zip").is_symlink()


def test_signed_means_a_signature_exists(gate: Gate) -> None:
    """The fake cosign exits 0 and writes nothing."""
    gate.configure("trivy")
    outcome = gate.scan(sign=True)
    assert outcome.blocked
    assert json.loads(outcome.files()["signing_status.json"])["status"] != "signed"


def test_verify_env_does_not_print_a_pass_it_did_not_earn(gate: Gate) -> None:
    gate.configure("trivy")
    gate.script("echo", "#!/bin/sh\nexit 1\n")
    done = gate.run("verify-env")
    assert done.returncode != 0 or '"PASS"' not in done.stdout


def test_a_scanner_that_never_ends_is_a_recorded_fail(gate: Gate) -> None:
    config = gate.configure("semgrep")
    config["scanners"][0]["timeout_seconds"] = 1
    gate.write_config()
    gate.script("semgrep", "#!/bin/sh\nsleep 50\n")
    outcome = gate.scan()
    assert outcome.blocked and not outcome.crashed
    (record,) = outcome.pdrs().values()
    assert record["exit_code"] == 124
    assert "killed after 1 seconds" in record["reason"]
