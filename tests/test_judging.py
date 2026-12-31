"""The decision: parsed findings against the policy, never the exit code alone.

The reports in tests/fixtures come from the real tools (see the README there).
"""

from datetime import date
from pathlib import Path

import pytest

from sentinel.core.config import ConfigParseError
from sentinel.core.pdr_factory import build_all_pdrs, judge, overall_verdict
from sentinel.models.finding import Finding
from sentinel.models.pdr import Decision
from tests.helpers import (
    NOTHING_DECLARED,
    TARGET_HASH,
    make_inventory,
    make_policy,
    make_scan_result,
)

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
    return judge(make_scan_result(name, report, exit_code), policy, NOTHING_DECLARED, today)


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
        judgement = judge(scan_result, make_policy(scanners=("trivy",)), NOTHING_DECLARED, TODAY)
        assert judgement.decision == Decision.FAIL
        assert "no output (exit code 1)" in judgement.reason

    def test_a_command_that_never_named_the_target_is_not_a_scan_of_it(self) -> None:
        scan_result = make_scan_result("semgrep", target="/src")
        object.__setattr__(scan_result, "command", ("semgrep", "scan", "."))
        judgement = judge(scan_result, make_policy(), NOTHING_DECLARED, TODAY)
        assert judgement.decision == Decision.FAIL
        assert "{target}" in judgement.reason


def _judge_files(inventory, rules: str = "", today: date = TODAY):
    """The real report on: a pinned-and-unpinned requirements.txt, a uv.lock, and two poms."""
    report = (FIXTURES / "trivy-dependency-files.json").read_text(encoding="utf-8")
    policy = make_policy(rules, scanners=("trivy",))
    return judge(make_scan_result("trivy", report), policy, inventory, today)


class TestUnreadDependencies:
    def test_files_that_trivy_read_pass_and_are_named(self) -> None:
        judgement = _judge_files(make_inventory(pinned=("pom/pom.xml", "uv/pyproject.toml")))
        assert judgement.decision == Decision.PASS
        assert "uv/uv.lock" in judgement.notes[0]
        assert "uv/pyproject.toml" in judgement.notes[1]

    @pytest.mark.parametrize("path", ["nolock/pyproject.toml", "pom-no-version/pom.xml"])
    def test_a_file_that_was_left_out_blocks(self, path: str) -> None:
        judgement = _judge_files(make_inventory(pinned=(path,)))
        assert judgement.decision == Decision.FAIL
        assert judgement.finding_count == 1
        assert f"unscanned-dependencies in {path}" in judgement.reason

    def test_a_listed_file_with_unpinned_lines_blocks(self) -> None:
        """Trivy reports mixed/requirements.txt as read, without its unpinned flask."""
        assert _judge_files(make_inventory("mixed/requirements.txt")).decision == Decision.FAIL

    def test_no_threshold_lets_it_through(self) -> None:
        inventory = make_inventory(pinned=("nolock/pyproject.toml",))
        assert _judge_files(inventory, "fail_on: {sca: critical}").decision == Decision.FAIL

    def test_a_person_can_accept_it_for_a_while(self) -> None:
        rules = """
accepted_risks:
  - id: unscanned-dependencies
    package: nolock/pyproject.toml
    reason: Internal tool, lock file planned.
    approver: Jane Doe
    expires: 2026-06-01
"""
        inventory = make_inventory(pinned=("nolock/pyproject.toml",))
        assert _judge_files(inventory, rules).decision == Decision.WARNING_ACCEPTED
        assert _judge_files(inventory, rules, date(2026, 6, 2)).decision == Decision.FAIL
        other = make_inventory(pinned=("other/pyproject.toml",))
        assert _judge_files(other, rules).decision == Decision.FAIL

    def test_code_no_rule_covers_is_noted_but_does_not_block(self) -> None:
        report = '{"results": [], "paths": {"scanned": ["/src/a.py"]}}'
        judgement = judge(
            make_scan_result("semgrep", report), make_policy(),
            make_inventory(py=1, js=1, java=8), TODAY,
        )
        assert judgement.decision == Decision.PASS
        assert "not checked by any rule: 8 .java, 1 .js" in judgement.notes

    @pytest.mark.parametrize("paths", ['{"scanned": []}', "{}", "null"])
    def test_a_code_scanner_that_read_nothing_blocks(self, paths: str) -> None:
        """Semgrep does this, with exit code 0, if git refuses to list the files."""
        result = make_scan_result("semgrep", f'{{"results": [], "paths": {paths}}}')
        policy = make_policy("fail_on: {sast: critical}")
        judgement = judge(result, policy, make_inventory(py=3), TODAY)
        assert judgement.decision == Decision.FAIL
        assert "unscanned-source in ." in judgement.reason
        assert "not checked by any rule: 3 .py" in judgement.notes
        # Without source code, there was nothing to read.
        assert judge(result, policy, make_inventory(), TODAY).decision == Decision.PASS

    def test_a_byte_order_mark_blocks_the_code_scanner_only(self) -> None:
        report = '{"results": [], "paths": {"scanned": ["/src/a.py"]}}'
        inventory = make_inventory(marked=("a.py",), py=1)
        policy = make_policy("fail_on: {sast: critical}", scanners=("semgrep", "syft"))
        judgement = judge(make_scan_result("semgrep", report), policy, inventory, TODAY)
        assert judgement.decision == Decision.FAIL
        assert "byte-order-mark in a.py" in judgement.reason
        sbom = make_scan_result("syft", '{"artifacts": []}')
        assert judge(sbom, policy, inventory, TODAY).decision == Decision.PASS

    def test_text_in_utf_16_blocks_the_secret_scanner_only(self) -> None:
        inventory = make_inventory(utf_16=("new.env",))
        policy = make_policy("fail_on: {sca: critical}", scanners=("trivy", "semgrep"))
        trivy = make_scan_result("trivy", '{"SchemaVersion": 2, "Results": []}')
        judgement = judge(trivy, policy, inventory, TODAY)
        assert judgement.decision == Decision.FAIL
        assert "utf-16-text in new.env" in judgement.reason
        assert any("Save it as UTF-8" in note for note in judgement.notes)
        assert judge(make_scan_result(), policy, inventory, TODAY).decision == Decision.PASS

    def test_a_byte_order_mark_does_not_replace_the_other_gap(self) -> None:
        result = make_scan_result("semgrep", '{"results": [], "paths": {"scanned": []}}')
        inventory = make_inventory(marked=("a.py",), py=1)
        judgement = judge(result, make_policy(), inventory, TODAY)
        assert [f.id for f in judgement.over_threshold] == ["byte-order-mark", "unscanned-source"]

    def test_code_without_rules_can_be_accepted_for_a_while(self) -> None:
        rules = """
accepted_risks:
  - id: unscanned-source
    package: .
    reason: Java only, rules planned.
    approver: Jane Doe
    expires: 2026-06-01
"""
        result = make_scan_result("semgrep", '{"results": [], "paths": {"scanned": []}}')
        for day, decision in (
            (date(2026, 6, 1), Decision.WARNING_ACCEPTED),
            (date(2026, 6, 2), Decision.FAIL),
        ):
            judgement = judge(result, make_policy(rules), make_inventory(java=8), day)
            assert judgement.decision == decision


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
        pdrs = build_all_pdrs(results, policy, TARGET_HASH, NOTHING_DECLARED)
        return overall_verdict(policy, pdrs)

    def test_a_required_scanner_blocks(self) -> None:
        assert self._verdict(required="semgrep", broken="semgrep") == Decision.FAIL

    def test_an_advisory_scanner_does_not(self) -> None:
        assert self._verdict(required="semgrep", broken="syft") == Decision.PASS

    def test_a_required_scanner_without_a_record_blocks(self) -> None:
        assert overall_verdict(make_policy(), []) == Decision.FAIL


class TestDatabaseAge:
    """The answer is what the real trivy 0.69.3 printed on 2026-12-29."""

    ANSWER = (
        b'{"Version":"0.69.3","VulnerabilityDB":{"Version":2,'
        b'"NextUpdate":"2026-12-30T13:11:29.613541102Z","UpdatedAt":"2026-12-29T13:11:29.613541533Z",'
        b'"DownloadedAt":"2026-12-29T15:54:07.915058602Z"}}'
    )

    def _judge(self, answer: bytes, today: date, rules: str = "max_database_age_days: 7"):
        scan = make_scan_result("trivy", '{"SchemaVersion": 2}', database=answer)
        return judge(scan, make_policy(rules, scanners=("trivy",)), NOTHING_DECLARED, today)

    @pytest.mark.parametrize(
        ("today", "decision"),
        [
            (date(2026, 12, 29), Decision.PASS),
            (date(2027, 1, 5), Decision.PASS),
            (date(2027, 1, 6), Decision.FAIL),
            (date(2026, 12, 28), Decision.PASS),  # a clock that is a little ahead
            (date(2026, 12, 27), Decision.FAIL),
        ],
    )
    def test_limit(self, today: date, decision: Decision) -> None:
        judgement = self._judge(self.ANSWER, today)
        assert judgement.decision is decision
        assert judgement.database_date and judgement.database_date.date() == date(2026, 12, 29)

    def test_trivy_without_a_database_answers_with_its_version_only(self) -> None:
        judgement = self._judge(b'{"Version":"0.69.3"}', date(2026, 12, 29))
        assert judgement.decision is Decision.FAIL
        assert judgement.database_date is None

    def test_can_be_accepted_like_any_other_finding(self) -> None:
        rules = """
max_database_age_days: 7
accepted_risks:
  - {id: stale-vulnerability-data, package: trivy, reason: No network., approver: Jane,
     expires: 2027-02-01}
"""
        judgement = self._judge(self.ANSWER, date(2027, 1, 20), rules)
        assert judgement.decision is Decision.WARNING_ACCEPTED

    @pytest.mark.parametrize("limit", ["0", "-1", "yes", "1.5", "'7'"])
    def test_limit_must_be_a_number_of_days(self, limit: str) -> None:
        with pytest.raises(ConfigParseError):
            make_policy(f"max_database_age_days: {limit}")
