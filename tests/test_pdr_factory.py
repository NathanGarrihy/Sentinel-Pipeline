"""Tests for the PDR factory.

Covers build_pdr() and build_all_pdrs() with both known and unknown scanners,
verifying decision logic, evidence_path convention, and policy pass-through.
Accepted risks and VEX have their own files.
"""

import json
from datetime import UTC

from sentinel.core.pdr_factory import build_all_pdrs, build_pdr
from sentinel.models.pdr import Decision
from tests.helpers import NOTHING_DECLARED, TARGET_HASH, make_policy, make_scan_result

POLICY = make_policy(policy_version="0.1.0")


def _pdr(name: str, stdout: str, exit_code: int = 0):
    scan_result = make_scan_result(name, stdout, exit_code)
    return build_pdr(scan_result, POLICY, TARGET_HASH, NOTHING_DECLARED)


class TestBuildPdr:
    def test_input_hash_is_the_one_measured_before_the_scan(self) -> None:
        pdr = _pdr("semgrep", json.dumps({"results": []}))
        assert (pdr.input_hash_kind, pdr.input_hash) == TARGET_HASH

    def test_policy_version_passed_through(self) -> None:
        policy = make_policy(policy_version="1.2.3")
        pdr = build_pdr(make_scan_result(), policy, TARGET_HASH, NOTHING_DECLARED)
        assert pdr.policy_version == "1.2.3"

    def test_evidence_path_convention(self) -> None:
        sr = make_scan_result("trivy",
                               stdout=json.dumps({"Results": []}))
        pdr = build_pdr(sr, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert pdr.evidence_path == "raw/trivy-output.json"

    def test_timestamp_is_utc(self) -> None:
        sr = make_scan_result(stdout=json.dumps({"results": []}))
        pdr = build_pdr(sr, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert pdr.timestamp.tzinfo is UTC

    def test_pass_decision_on_clean_semgrep(self) -> None:
        sr = make_scan_result(
            "semgrep",
            stdout=json.dumps({"results": []}),
            exit_code=0,
        )
        pdr = build_pdr(sr, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert pdr.decision == Decision.PASS

    def test_fail_decision_on_semgrep_findings(self) -> None:
        sr = make_scan_result(
            "semgrep",
            stdout=json.dumps({"results": [{"check_id": "rule1"}]}),
            exit_code=1,
        )
        pdr = build_pdr(sr, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert pdr.decision == Decision.FAIL

    def test_fail_decision_on_semgrep_error(self) -> None:
        # Exit 2 = semgrep config error
        sr = make_scan_result("semgrep", stdout="", exit_code=2)
        pdr = build_pdr(sr, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert pdr.decision == Decision.FAIL

    def test_pass_decision_on_clean_trivy(self) -> None:
        sr = make_scan_result(
            "trivy",
            stdout=json.dumps({"Results": None}),
            exit_code=0,
        )
        pdr = build_pdr(sr, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert pdr.decision == Decision.PASS

    def test_fail_decision_on_trivy_vulns(self) -> None:
        sr = make_scan_result(
            "trivy",
            stdout=json.dumps({"Results": [{"Vulnerabilities": [{"VulnID": "CVE-1"}]}]}),
            exit_code=1,
        )
        pdr = build_pdr(sr, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert pdr.decision == Decision.FAIL

    def test_pass_decision_on_clean_checkov(self) -> None:
        sr = make_scan_result(
            "checkov",
            stdout=json.dumps({"results": {"failed_checks": []}}),
            exit_code=0,
        )
        pdr = build_pdr(sr, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert pdr.decision == Decision.PASS

    def test_pass_decision_on_clean_syft(self) -> None:
        sr = make_scan_result(
            "syft",
            stdout=json.dumps({"artifacts": []}),
            exit_code=0,
        )
        pdr = build_pdr(sr, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert pdr.decision == Decision.PASS

    def test_unknown_scanner_produces_fail(self) -> None:
        # Decision #2: unknown scanner → FAIL, not PASS
        sr = make_scan_result("grype", stdout='{"results": []}')
        pdr = build_pdr(sr, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert pdr.decision == Decision.FAIL

    def test_unknown_scanner_evidence_path_still_set(self) -> None:
        sr = make_scan_result("grype")
        pdr = build_pdr(sr, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert pdr.evidence_path == "raw/grype-output.json"


class TestBuildAllPdrs:
    def test_returns_one_pdr_per_result(self) -> None:
        results = [
            make_scan_result("semgrep", stdout=json.dumps({"results": []})),
            make_scan_result("trivy",
                              stdout=json.dumps({"Results": []})),
        ]
        pdrs = build_all_pdrs(results, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert len(pdrs) == 2

    def test_order_preserved(self) -> None:
        results = [
            make_scan_result("semgrep", stdout=json.dumps({"results": []}), exit_code=0),
            make_scan_result("trivy",
                              stdout=json.dumps({"Results": [{"Vulnerabilities": [{"v": 1}]}]}),
                              exit_code=1),
        ]
        pdrs = build_all_pdrs(results, POLICY, TARGET_HASH, NOTHING_DECLARED)
        assert pdrs[0].decision == Decision.PASS
        assert pdrs[1].decision == Decision.FAIL

    def test_empty_list_returns_empty(self) -> None:
        assert build_all_pdrs([], POLICY, TARGET_HASH, NOTHING_DECLARED) == []
