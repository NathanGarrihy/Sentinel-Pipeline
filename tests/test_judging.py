"""The decision: parsed findings against the policy, never the exit code alone.

The reports in tests/fixtures come from the real tools (see the README there).
"""

from datetime import date
from pathlib import Path

import pytest

from sentinel.core.pdr_factory import build_all_pdrs, judge, overall_verdict
from sentinel.models.finding import Finding
from sentinel.models.pdr import Decision
from tests.helpers import TARGET_HASH, make_policy, make_scan_result

FIXTURES = Path(__file__).parent / "fixtures"
TODAY = date(2026, 6, 1)

ACCEPT_PYYAML = """
accepted_risks:
  - id: CVE-2020-14343
    package: PyYAML
    reason: The loader only reads files we ship.
    approver: Jane Doe
    expires: 2026-06-01
"""


def _judge(fixture: str, rules: str = "", exit_code: int = 0, today: date = TODAY):
    name = fixture.partition("-")[0]
    report = (FIXTURES / f"{fixture}.json").read_text(encoding="utf-8")
    policy = make_policy(rules, scanners=(name,))
    return judge(make_scan_result(name, report, exit_code), policy, today)


class TestRealReports:
    """Every one of these exits 0 as configured in sentinel.yaml, except checkov."""

    @pytest.mark.parametrize(
        ("fixture", "exit_code", "blocking"),
        [
            ("semgrep", 0, {"dangerous-eval"}),  # weak-hash-md5 is WARNING, below 'high'
            ("trivy-secret", 0, {"aws-access-key-id"}),
            ("trivy-vulnerabilities", 0, {"CVE-2020-14343"}),
            ("checkov", 1, {"CKV_DOCKER_2", "CKV_DOCKER_3"}),
        ],
    )
    def test_findings_fail_whatever_the_exit_code(self, fixture, exit_code, blocking) -> None:
        judgement = _judge(fixture, exit_code=exit_code)
        assert judgement.decision == Decision.FAIL
        assert {finding.id for finding in judgement.over_threshold} == blocking
        assert next(iter(blocking)) in judgement.reason or len(blocking) > 1
        assert judgement.tool_version

    def test_sbom_passes_and_says_how_much_it_saw(self) -> None:
        judgement = _judge("syft")
        assert judgement.decision == Decision.PASS
        assert judgement.notes == ("packages listed: 1",)

    def test_file_paths_are_relative_to_the_target(self) -> None:
        (finding,) = _judge("semgrep").over_threshold
        assert finding.package == "app.py"

    def test_a_vulnerability_keeps_everything_the_policy_matches_on(self) -> None:
        assert _judge("trivy-vulnerabilities").over_threshold == (
            Finding(
                id="CVE-2020-14343",
                severity="critical",
                package="PyYAML",
                version="5.3.1",
                purl="pkg:pypi/pyyaml@5.3.1",
                aliases=("GHSA-8q59-q68h-6hv4",),
            ),
        )


class TestThresholds:
    def test_a_lower_threshold_catches_more(self) -> None:
        judgement = _judge("semgrep", "fail_on: {sast: medium}")
        assert len(judgement.over_threshold) == 2

    def test_below_the_threshold_passes_but_is_counted(self) -> None:
        judgement = _judge("semgrep", "fail_on: {sast: critical}")
        assert judgement.decision == Decision.PASS
        assert judgement.finding_count == 2
        assert judgement.reason.startswith("Findings: 2.")


class TestAcceptedRisks:
    def test_accepted_on_the_last_day(self) -> None:
        judgement = _judge("trivy-vulnerabilities", ACCEPT_PYYAML)
        assert judgement.decision == Decision.WARNING_ACCEPTED
        (accepted,) = judgement.accepted
        assert accepted.accepted_by == "Jane Doe"
        assert accepted.reason == "The loader only reads files we ship."
        assert "Jane Doe" in judgement.reason

    def test_expired_the_day_after(self) -> None:
        judgement = _judge("trivy-vulnerabilities", ACCEPT_PYYAML, today=date(2026, 6, 2))
        assert judgement.decision == Decision.FAIL
        assert "expired on 2026-06-01" in judgement.notes[0]

    def test_an_alias_names_the_same_finding(self) -> None:
        rules = ACCEPT_PYYAML.replace("CVE-2020-14343", "GHSA-8q59-q68h-6hv4")
        assert _judge("trivy-vulnerabilities", rules).decision == Decision.WARNING_ACCEPTED

    def test_does_not_cover_other_findings(self) -> None:
        judgement = _judge("trivy-vulnerabilities", "fail_on: {sca: medium}" + ACCEPT_PYYAML)
        assert judgement.decision == Decision.FAIL
        assert [f.id for f in judgement.over_threshold] == [
            "CVE-2024-35195", "CVE-2024-47081", "CVE-2026-25645"
        ]
        assert len(judgement.accepted) == 1

    def test_does_not_rescue_a_scan_that_broke(self) -> None:
        judgement = _judge("trivy-vulnerabilities", ACCEPT_PYYAML, exit_code=2)
        assert judgement.decision == Decision.FAIL


class TestBrokenScans:
    def test_the_reason_quotes_the_tool(self) -> None:
        scan_result = make_scan_result("trivy", "", 1)
        judgement = judge(scan_result, make_policy(scanners=("trivy",)), TODAY)
        assert judgement.decision == Decision.FAIL
        assert "no output (exit code 1)" in judgement.reason

    def test_a_command_that_never_named_the_target_is_not_a_scan_of_it(self) -> None:
        scan_result = make_scan_result("semgrep", target="/src")
        object.__setattr__(scan_result, "command", ("semgrep", "scan", "."))
        judgement = judge(scan_result, make_policy(), TODAY)
        assert judgement.decision == Decision.FAIL
        assert "{target}" in judgement.reason


class TestOverallVerdict:
    def _verdict(self, required: str, broken: str) -> Decision:
        scanners = ("semgrep", "syft")
        policy = make_policy(scanners=scanners)
        config = policy.config.model_copy(update={"scanners": [
            s.model_copy(update={"required": s.name == required}) for s in policy.config.scanners
        ]})
        object.__setattr__(policy, "config", config)
        clean = {"semgrep": '{"results": []}', "syft": '{"artifacts": []}'}
        results = [make_scan_result(n, "" if n == broken else clean[n]) for n in scanners]
        return overall_verdict(policy, build_all_pdrs(results, policy, TARGET_HASH))

    def test_a_required_scanner_blocks(self) -> None:
        assert self._verdict(required="semgrep", broken="semgrep") == Decision.FAIL

    def test_an_advisory_scanner_does_not(self) -> None:
        assert self._verdict(required="semgrep", broken="syft") == Decision.PASS

    def test_a_required_scanner_without_a_record_blocks(self) -> None:
        assert overall_verdict(make_policy(), []) == Decision.FAIL
