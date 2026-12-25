"""When may a VEX document excuse a finding? The near misses are in tests/redteam."""

import hashlib
import json
from datetime import date

import pytest

from sentinel.core.config import VexConfig
from sentinel.core.vex import find_acceptance, purl_matches
from sentinel.models.finding import Finding, Severity

FINDING = Finding(
    id="CVE-2020-14343", severity=Severity.CRITICAL, package="PyYAML", version="5.3",
    purl="pkg:pypi/pyyaml@5.3", aliases=("GHSA-8q59-q68h-6hv4",),
)
EVIDENCE = b'{"case": "CVE-2020-14343"}'


def _document(**changes: object) -> bytes:
    """What ProveIt writes: the application as product, the library as subcomponent."""
    statement = {
        "vulnerability": {"name": "CVE-2020-14343"},
        "products": [
            {"@id": "pkg:generic/shop@1.0", "subcomponents": [{"@id": "pkg:pypi/PyYAML@5.3"}]}
        ],
        "status": "not_affected",
        "justification": "vulnerable_code_not_in_execute_path",
        "impact_statement": "Only safe_load is called.",
        "status_notes": f"proveit:evidence-sha256={hashlib.sha256(EVIDENCE).hexdigest()} "
        "proveit:approved-by=Jane Doe",
        **changes,
    }
    return json.dumps({
        "@context": "https://openvex.dev/ns/v0.2.0", "@id": "urn:x", "author": "sec@example.com",
        "timestamp": "2026-05-01T00:00:00Z", "version": 1, "statements": [statement],
    }).encode()


def _find(document: bytes, evidence: bytes | None = EVIDENCE, **settings: object):
    config = VexConfig(files=["a.vex.json"], trusted_authors=["sec@example.com"], **settings)
    files = {"a.vex.json": document}
    if evidence is not None:
        files["a.evidence.json"] = evidence
    return find_acceptance(FINDING, config, files, today=date(2026, 6, 1))


def test_says_who_and_why() -> None:
    accepted, notes = _find(_document(), require_proof=True)
    assert accepted is not None
    assert accepted.accepted_by == "sec@example.com (approved by Jane Doe)"
    assert accepted.reason == (
        "vulnerable_code_not_in_execute_path: Only safe_load is called."
    )
    assert accepted.document == "a.vex.json"
    assert notes == []


def test_an_alias_is_enough() -> None:
    document = _document(vulnerability={"name": "GHSA-8q59-q68h-6hv4"})
    assert _find(document)[0] is not None


@pytest.mark.parametrize(
    ("document", "evidence", "note"),
    [
        (_document(), b"{}", "does not match the hash"),
        (_document(), None, "is missing"),
        (_document(status_notes=""), EVIDENCE, "markers are missing"),
        (_document(status="affected"), EVIDENCE, "status is affected"),
        (_document(justification=None), EVIDENCE, "no justification"),
        (b"not json", EVIDENCE, "not a valid OpenVEX"),
    ],
)
def test_a_refusal_is_explained(document: bytes, evidence: bytes | None, note: str) -> None:
    accepted, notes = _find(document, evidence, require_proof=True)
    assert accepted is None
    assert note in notes[0]


@pytest.mark.parametrize(
    ("stated", "found", "same"),
    [
        ("pkg:pypi/PyYAML@5.3", "pkg:pypi/pyyaml@5.3", True),
        ("pkg:pypi/typing_extensions@4", "pkg:pypi/typing-extensions@4", True),
        ("pkg:npm/%40angular/core@1.0", "pkg:npm/@angular/core@1.0", True),
        ("pkg:deb/debian/curl@8-1", "pkg:deb/debian/curl@8-1?arch=amd64", True),
        ("pkg:deb/debian/curl@8-1?arch=arm64", "pkg:deb/debian/curl@8-1?arch=amd64", False),
        ("pkg:rpm/rh/a@1?epoch=1", "pkg:rpm/rh/a@1", False),
        ("pkg:pypi/pyyaml", "pkg:pypi/pyyaml@5.3", False),
        ("pkg:pypi/pyyaml@5.3.1", "pkg:pypi/pyyaml@5.3", False),
        ("", "", False),
    ],
)
def test_purl_matches(stated: str, found: str, same: bool) -> None:
    assert purl_matches(stated, found) is same
