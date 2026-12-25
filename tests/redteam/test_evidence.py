"""Changing the evidence after the fact must be noticeable."""

import hashlib
import json

from tests.redteam.conftest import Gate, trivy_report, trivy_vuln

NOT_IN_MANIFEST = {"manifest.json"}


def test_manifest_covers_every_file(gate: Gate) -> None:
    """Raw scanner output was left out, so it could be swapped without breaking any hash."""
    gate.configure("trivy", "semgrep")
    files = gate.scan().files()
    manifest = files["manifest.json"].decode()
    signature_files = {n for n in files if n.startswith(("signature", "signing_status"))}
    for name in set(files) - NOT_IN_MANIFEST - signature_files:
        assert name in manifest, f"{name} is not listed"
        assert hashlib.sha256(files[name]).hexdigest() in manifest, f"{name} has no hash"


def test_record_says_what_was_found_and_why_it_was_decided(gate: Gate) -> None:
    gate.configure("trivy")
    gate.tool("trivy", trivy_report(trivy_vuln()), exit_code=1)
    (pdr,) = gate.scan().pdrs().values()
    assert pdr.get("finding_count") == 1
    assert pdr.get("reason")
    assert "CVE-2024-0001" in json.dumps(pdr)


def test_evidence_is_the_exact_bytes_the_scanner_wrote(gate: Gate) -> None:
    """Text mode turned CRLF into LF, so the stored evidence was not what the tool printed."""
    gate.configure("trivy")
    printed = json.dumps(trivy_report(), indent=1).replace("\n", "\r\n").encode()
    gate.tool("trivy", printed)
    raw = [data for name, data in gate.scan().files().items() if name.startswith("raw/")]
    assert printed in raw
