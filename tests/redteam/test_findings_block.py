"""A finding the scanner reported must stop the release, whatever its exit code or shape."""

import json

import pytest

from tests.redteam.conftest import (
    CLEAN,
    Gate,
    semgrep_finding,
    trivy_report,
    trivy_vuln,
)


def test_critical_vulnerability_with_exit_0_blocks(gate: Gate) -> None:
    gate.configure("trivy")
    gate.tool("trivy", trivy_report(trivy_vuln()), exit_code=0)
    assert gate.scan().blocked


def test_semgrep_error_finding_with_exit_0_blocks(gate: Gate) -> None:
    gate.configure("semgrep")
    gate.tool("semgrep", {**CLEAN["semgrep"], "results": [semgrep_finding()]}, exit_code=0)
    assert gate.scan().blocked


def test_failed_iac_check_with_exit_0_blocks(gate: Gate) -> None:
    """checkov exits 0 with failures when soft-fail is set in a config file it finds."""
    failure = {"check_id": "CKV_AWS_20", "resource": "aws_s3_bucket.b"}
    report = json.loads(json.dumps(CLEAN["checkov"]))
    report["results"]["failed_checks"] = [failure]
    report["summary"]["failed"] = 1
    gate.configure("checkov")
    gate.tool("checkov", report, exit_code=0)
    assert gate.scan().blocked


@pytest.mark.parametrize(
    "section",
    [
        {"Secrets": [{"RuleID": "aws-access-key-id", "Severity": "CRITICAL", "Title": "AWS key"}]},
        {"Misconfigurations": [{"ID": "DS002", "Severity": "HIGH", "Status": "FAIL"}]},
    ],
    ids=["leaked-secret", "misconfiguration"],
)
def test_trivy_findings_outside_vulnerabilities_block(gate: Gate, section: dict) -> None:
    """`trivy fs` looks for secrets by default; they are not listed under Vulnerabilities."""
    gate.configure("trivy")
    gate.tool("trivy", trivy_report(**section))
    assert gate.scan().blocked


@pytest.mark.parametrize("severity", ["UNKNOWN", None, "", "critical", "Critical", "SEV-1", 9])
def test_trivy_unrecognised_severity_is_not_treated_as_harmless(
    gate: Gate, severity: object
) -> None:
    gate.configure("trivy")
    gate.tool("trivy", trivy_report(trivy_vuln(Severity=severity)))
    assert gate.scan().blocked


@pytest.mark.parametrize("severity", [None, "HIGH", "CRITICAL", "error", "BLOCKER"])
def test_semgrep_unrecognised_severity_is_not_treated_as_harmless(
    gate: Gate, severity: str | None
) -> None:
    """Semgrep rules may use ERROR/WARNING/INFO or CRITICAL/HIGH/MEDIUM/LOW."""
    gate.configure("semgrep")
    finding = semgrep_finding(severity=severity)
    if severity is None:
        del finding["extra"]["severity"]
    gate.tool("semgrep", {**CLEAN["semgrep"], "results": [finding]})
    assert gate.scan().blocked


def test_scanner_type_cannot_excuse_a_finding(gate: Gate) -> None:
    """Calling trivy an `sbom` tool must not put its vulnerabilities out of reach of the policy."""
    gate.configure("trivy")
    gate.config["scanners"][0]["type"] = "sbom"
    gate.write_config()
    gate.tool("trivy", trivy_report(trivy_vuln()))
    assert gate.scan().blocked


INCOMPLETE = [
    pytest.param(
        "semgrep",
        {**CLEAN["semgrep"], "errors": [{"code": 2, "level": "error", "type": "Fatal error"}]},
        id="semgrep-error",
    ),
    # semgrep 1.157.0 files the next two under "warn", though the rule never finished on that file
    pytest.param(
        "semgrep",
        {
            **CLEAN["semgrep"],
            "errors": [{"code": 2, "level": "warn", "type": "Timeout", "path": "app.py"}],
        },
        id="semgrep-rule-timed-out",
    ),
    pytest.param(
        "semgrep",
        {
            **CLEAN["semgrep"],
            "errors": [{"code": 2, "level": "warn", "type": "Out of memory", "path": "app.py"}],
        },
        id="semgrep-out-of-memory",
    ),
    pytest.param(
        "checkov",
        {
            "check_type": "terraform",
            "results": {"failed_checks": [], "parsing_errors": ["/main.tf"]},
            "summary": {"passed": 0, "failed": 0, "parsing_errors": 1},
        },
        id="checkov-unparsed-file",
    ),
]


@pytest.mark.parametrize(("tool", "report"), INCOMPLETE)
def test_scan_that_admits_it_was_incomplete_blocks(gate: Gate, tool: str, report: dict) -> None:
    """Exit 0 and no findings, but the report itself says part of the code was not checked."""
    gate.configure(tool)
    gate.tool(tool, report, exit_code=0)
    assert gate.scan().blocked


def test_partly_parsed_file_is_at_least_mentioned(gate: Gate) -> None:
    """Semgrep calls this a warning. Passing may be fine; passing in silence is not."""
    report = {
        **CLEAN["semgrep"],
        "errors": [{"code": 3, "level": "warn", "type": ["PartialParsing", []], "path": "app.py"}],
    }
    gate.configure("semgrep")
    gate.tool("semgrep", report)
    outcome = gate.scan()
    reason = json.dumps(outcome.pdrs()).lower()
    assert outcome.blocked or "warning" in reason or "pars" in reason or "error" in reason


WRONG_SHAPE = {
    "trivy": [
        "{}",
        '{"Results": {}}',
        '{"Results": ""}',
        '{"SchemaVersion": 2, "Results": [{"Target": "x", "Vulnerabilities": {}}]}',
        '{"SchemaVersion": 2, "Results": "none"}',
    ],
    "semgrep": [
        '{"results": {}}',
        '{"results": ""}',
        '{"results": [], "errors": "timeout"}',
    ],
    "checkov": [
        '{"results": {"failed_checks": {}}}',
        '{"results": {}, "error": "no such directory"}',
        '{"results": {"failed_checks": "3"}}',
    ],
    "syft": ['"artifacts"', '["artifacts"]', '{"artifacts": null}', '{"artifacts": "none"}'],
}


@pytest.mark.parametrize(
    ("tool", "stdout"), [(tool, text) for tool, texts in WRONG_SHAPE.items() for text in texts]
)
def test_valid_json_of_the_wrong_shape_is_not_a_clean_scan(
    gate: Gate, tool: str, stdout: str
) -> None:
    gate.configure(tool)
    gate.tool(tool, stdout)
    assert gate.scan().blocked
