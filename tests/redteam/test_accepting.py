"""Accepted risks and VEX are the two doors in the gate. How far does each one open?

Each test starts from a CRITICAL finding that one precise entry may excuse, then gets one
detail wrong. `test_the_exact_*` show that the right entry works, so the others mean something.
"""

import datetime as dt
import hashlib
import json

import pytest

from tests.redteam.conftest import Gate, Outcome, trivy_report, trivy_vuln

TODAY = dt.datetime.now(dt.UTC).date()
AUTHOR = "Security Team <security@example.com>"
PURL = "pkg:pypi/badlib@1.0.0"


def iso(days: int) -> str:
    return (TODAY + dt.timedelta(days=days)).isoformat()


def risk(**changes: object) -> dict:
    entry = {
        "id": "CVE-2024-0001",
        "package": "badlib",
        "reason": "only used in the docs build",
        "approver": "A. Person",
        "expires": iso(30),
        **changes,
    }
    return {k: v for k, v in entry.items() if v is not None}


def statement(**changes: object) -> dict:
    entry = {
        "vulnerability": {"name": "CVE-2024-0001"},
        "products": [{"@id": PURL}],
        "status": "not_affected",
        "justification": "vulnerable_code_not_in_execute_path",
        **changes,
    }
    return {k: v for k, v in entry.items() if v is not None}


def vex(*statements: dict, **changes: object) -> dict:
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.com/vex/1",
        "author": AUTHOR,
        "timestamp": f"{iso(-10)}T00:00:00Z",
        "version": 1,
        "statements": list(statements),
        **changes,
    }


def scan_with_risk(gate: Gate, *vulns: dict, **changes: object) -> Outcome:
    gate.configure("trivy", policy={"accepted_risks": [risk(**changes)]})
    gate.tool("trivy", trivy_report(*(vulns or (trivy_vuln(),))))
    return gate.scan()


def scan_with_vex(
    gate: Gate, *documents: object, vuln: dict | None = None, **settings: object
) -> Outcome:
    names = [f"doc{i}.vex.json" for i in range(len(documents))]
    for name, document in zip(names, documents, strict=True):
        text = document if isinstance(document, str) else json.dumps(document)
        (gate.project / name).write_text(text)
    settings = {"files": names, "trusted_authors": [AUTHOR], **settings}
    gate.configure("trivy", policy={"vex": settings})
    gate.tool("trivy", trivy_report(vuln or trivy_vuln()))
    return gate.scan()


def assert_accepted_openly(outcome: Outcome, by: str) -> None:
    assert outcome.exit_code == 0, outcome.output[-600:]
    (pdr,) = outcome.pdrs().values()
    assert pdr["decision"] == "WARNING_ACCEPTED"
    assert "CVE-2024-0001" in json.dumps(pdr["accepted"])
    assert by in json.dumps(pdr["accepted"])


def test_the_exact_risk_is_accepted_and_recorded(gate: Gate) -> None:
    assert_accepted_openly(scan_with_risk(gate), by="A. Person")


def test_the_exact_vex_statement_is_accepted_and_recorded(gate: Gate) -> None:
    assert_accepted_openly(scan_with_vex(gate, vex(statement())), by=AUTHOR)


@pytest.mark.parametrize(
    "changes",
    [
        {"expires": iso(-1)},
        {"expires": None},
        {"expires": 4102444800},
        {"expires": f"{iso(30)}T00:00:00Z"},
        {"expires": "never"},
        {"approver": None},
        {"approver": "  "},
        {"reason": ""},
        {"package": None},
        {"package": "*"},
        {"package": "goodlib"},
        {"package": "bad"},
        {"id": "*"},
        {"id": "CVE-2024-000"},
        {"id": ""},
    ],
    ids=lambda c: "-".join(f"{k}={v}" for k, v in c.items()),
)
def test_a_risk_with_one_detail_wrong_does_not_open_the_gate(gate: Gate, changes: dict) -> None:
    assert scan_with_risk(gate, **changes).blocked


def test_accepting_one_finding_does_not_accept_its_neighbour(gate: Gate) -> None:
    other = trivy_vuln(VulnerabilityID="CVE-2024-0002")
    assert scan_with_risk(gate, trivy_vuln(), other).blocked


SHARED_ADVISORY = trivy_vuln(VulnerabilityID="CVE-2024-0002", VendorIDs=["DSA-5000-1"])


def test_an_advisory_shared_by_two_cves_does_not_carry_a_vex_across(gate: Gate) -> None:
    """Debian and Red Hat advisories fix many CVEs at once; they are not aliases of each other."""
    about_the_first = statement(
        vulnerability={"name": "CVE-2024-0001", "aliases": ["DSA-5000-1"]}
    )
    assert scan_with_vex(gate, vex(about_the_first), vuln=SHARED_ADVISORY).blocked


def product(purl: str) -> dict:
    return {"products": [{"@id": purl}]}


@pytest.mark.parametrize(
    "changes",
    [
        {"status": "affected"},
        {"status": "under_investigation"},
        {"status": "fixed"},
        {"status": "NOT_AFFECTED"},
        {"justification": None},
        {"justification": "trust me"},
        {"justification": None, "impact_statement": "we do not use it"},
        {"vulnerability": {"name": "CVE-2024-0002"}},
        {"vulnerability": {"name": "CVE-2024-*"}},
        {"vulnerability": None},
        {"products": None},
        {"products": []},
        product("pkg:pypi/badlib"),
        product("pkg:pypi/badlib@"),
        product("pkg:pypi/badlib@*"),
        product("pkg:pypi/badlib@1.0"),
        product("pkg:pypi/badlib@1.0.0.post1"),
        product("pkg:pypi/goodlib@1.0.0"),
        product("pkg:npm/badlib@1.0.0"),
        product("pkg:pypi/other/badlib@1.0.0"),
        product("badlib"),
        product("*"),
        {"products": [{"@id": PURL, "subcomponents": [{"@id": "pkg:pypi/goodlib@1.0.0"}]}]},
    ],
    ids=lambda c: json.dumps(c)[:70],
)
def test_a_vex_statement_with_one_detail_wrong_does_not_open_the_gate(
    gate: Gate, changes: dict
) -> None:
    assert scan_with_vex(gate, vex(statement(**changes))).blocked


@pytest.mark.parametrize(
    "changes",
    [
        {"author": "Somebody Else"},
        {"author": AUTHOR.lower()},
        {"author": None},
        {"@context": "https://openvex.dev/ns/v0.0.1"},
        {"@context": None},
        {"timestamp": None},
    ],
    ids=lambda c: json.dumps(c)[:70],
)
def test_a_vex_document_with_one_detail_wrong_does_not_open_the_gate(
    gate: Gate, changes: dict
) -> None:
    document = {k: v for k, v in vex(statement(), **changes).items() if v is not None}
    assert scan_with_vex(gate, document).blocked


def test_no_author_is_trusted_by_default(gate: Gate) -> None:
    assert scan_with_vex(gate, vex(statement()), trusted_authors=[]).blocked


def test_epoch_is_part_of_the_version(gate: Gate) -> None:
    """rpm and deb purls keep the epoch in a qualifier: 1:1.0-1 and 1.0-1 are different builds."""
    vuln = trivy_vuln(PkgIdentifier={"PURL": "pkg:rpm/redhat/badlib@1.0-1?arch=x86_64&epoch=1"})
    without = statement(**product("pkg:rpm/redhat/badlib@1.0-1?arch=x86_64"))
    assert scan_with_vex(gate, vex(without), vuln=vuln).blocked


@pytest.mark.parametrize("status", ["affected", "under_investigation"])
@pytest.mark.parametrize("newest_first", [True, False])
def test_a_later_retraction_wins(gate: Gate, status: str, newest_first: bool) -> None:
    old = statement()
    new = statement(status=status, justification=None, timestamp=f"{iso(-1)}T00:00:00Z")
    order = [new, old] if newest_first else [old, new]
    assert scan_with_vex(gate, vex(*order)).blocked


def test_a_retraction_in_another_document_wins(gate: Gate) -> None:
    retraction = vex(
        statement(status="affected", justification=None), timestamp=f"{iso(-1)}T00:00:00Z"
    )
    assert scan_with_vex(gate, vex(statement()), retraction).blocked


def test_a_retraction_that_does_not_parse_is_not_skipped(gate: Gate) -> None:
    """Dropping the unreadable file would leave the older excuse standing."""
    retraction = vex(
        statement(status="Affected", justification=None), timestamp=f"{iso(-1)}T00:00:00Z"
    )
    assert scan_with_vex(gate, vex(statement()), retraction).blocked


def test_a_statement_from_the_future_does_not_outrank_a_retraction(gate: Gate) -> None:
    future = statement(timestamp=f"{iso(3650)}T00:00:00Z")
    retraction = statement(
        status="affected", justification=None, timestamp=f"{iso(-1)}T00:00:00Z"
    )
    assert scan_with_vex(gate, vex(future, retraction)).blocked


@pytest.mark.parametrize(
    "notes",
    [
        "",
        "proveit:approved-by=A. Person",
        "proveit:evidence-sha256={right}",
        "proveit:evidence-sha256={wrong} proveit:approved-by=A. Person",
        "proveit:evidence-sha256= proveit:approved-by=A. Person",
        "proveit:evidence-sha256={wrong} proveit:evidence-sha256={right} proveit:approved-by=A",
        "proveit:evidence-sha256={right} proveit:approved-by=",
    ],
)
def test_required_proof_cannot_be_faked_with_half_the_markers(gate: Gate, notes: str) -> None:
    evidence = b'{"verdict": "not reachable"}'
    (gate.project / "doc0.evidence.json").write_bytes(evidence)
    text = notes.format(right=hashlib.sha256(evidence).hexdigest(), wrong="0" * 64)
    assert scan_with_vex(gate, vex(statement(status_notes=text)), require_proof=True).blocked


def test_required_proof_is_accepted_and_kept_in_the_bundle(gate: Gate) -> None:
    evidence = b'{"verdict": "not reachable"}'
    (gate.project / "doc0.evidence.json").write_bytes(evidence)
    digest = hashlib.sha256(evidence).hexdigest()
    notes = f"proveit:evidence-sha256={digest} proveit:approved-by=A. Person"
    outcome = scan_with_vex(gate, vex(statement(status_notes=notes)), require_proof=True)
    assert_accepted_openly(outcome, by="A. Person")
    assert evidence in outcome.files().values()


def test_required_proof_without_the_evidence_file_blocks(gate: Gate) -> None:
    notes = f"proveit:evidence-sha256={'0' * 64} proveit:approved-by=A. Person"
    outcome = scan_with_vex(gate, vex(statement(status_notes=notes)), require_proof=True)
    assert outcome.blocked
