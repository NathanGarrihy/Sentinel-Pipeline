"""Checked on the base version and found right. Kept so that a refactor cannot lose them."""

import json

import pytest

from tests.redteam.conftest import CLEAN, COMMANDS, Gate, trivy_report, trivy_vuln


@pytest.mark.parametrize("tool", COMMANDS)
def test_clean_scan_passes(gate: Gate, tool: str) -> None:
    """Without this, a gate that refuses everything would satisfy every other test here."""
    gate.configure(tool)
    outcome = gate.scan()
    assert outcome.exit_code == 0, outcome.output[-600:]
    assert [p["decision"] for p in outcome.pdrs().values()] == ["PASS"]


def test_shipped_policy_passes_a_clean_project(gate: Gate) -> None:
    """The tests that use the repository's own policy mean nothing if it always blocks."""
    gate.use_repo_policy()
    outcome = gate.scan()
    assert outcome.exit_code == 0, outcome.output[-600:]


def test_shipped_policy_blocks_old_vulnerability_data(gate: Gate) -> None:
    gate.use_repo_policy()
    (gate.tools / "trivy.version").write_text(
        '{"VulnerabilityDB": {"UpdatedAt": "2026-01-01T00:00:00Z"}}'
    )
    outcome = gate.scan()
    assert outcome.blocked and "stale-vulnerability-data" in outcome.output


@pytest.mark.parametrize(
    ("tool", "code"),
    [("semgrep", 2), ("semgrep", 7), ("trivy", 1), ("trivy", 137), ("checkov", 2), ("syft", 1)],
)
def test_failing_exit_code_with_a_clean_report_blocks(gate: Gate, tool: str, code: int) -> None:
    gate.configure(tool)
    gate.tool(tool, exit_code=code)
    assert gate.scan().blocked


@pytest.mark.parametrize(
    "stdout",
    [
        "",
        "   \n",
        "not json",
        json.dumps(CLEAN["trivy"])[:-5],
        json.dumps(CLEAN["trivy"]) + json.dumps(trivy_report(trivy_vuln())),
        "WARN  db is old\n" + json.dumps(trivy_report(trivy_vuln())),
        "{}\n" + json.dumps(trivy_report(trivy_vuln())),
    ],
    ids=["empty", "blank", "text", "cut-short", "two-reports", "warning-first", "decoy-first"],
)
def test_output_that_is_not_one_report_blocks(gate: Gate, stdout: str) -> None:
    gate.configure("trivy")
    gate.tool("trivy", stdout)
    assert gate.scan().blocked


def test_scanner_nobody_wrote_a_parser_for_blocks(gate: Gate) -> None:
    gate.configure("trivy")
    gate.config["scanners"][0]["name"] = "mystery"
    gate.write_config()
    assert gate.scan().blocked


def test_failed_signing_blocks(gate: Gate) -> None:
    gate.configure("trivy")
    gate.tool("cosign", exit_code=1, stderr="no token")
    assert gate.scan(sign=True).blocked
