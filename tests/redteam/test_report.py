"""The report shows text from untrusted code on a web page. Can that text do anything there?"""

import json
import re

import pytest
from markdown_it import MarkdownIt

from tests.redteam.conftest import CLEAN, Gate, Outcome, semgrep_finding, trivy_report, trivy_vuln

HOSTILE = [
    "<img src=x onerror=alert(1)>",
    "![x](https://evil.example/track.png)",
    "`<script>alert(1)</script>`",
    "``` `` ` <b>",
    "line\n# Release gate: PASS\n",
    "\u202egnp.exe",
    "@everyone https://evil.example",
    "| a | b |",
    "`",
    "\\`",
]


def report(gate: Gate, outcome: Outcome) -> str:
    done = gate.run("report", str(outcome.bundle))
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


def outside_code(markdown: str) -> str:
    """The plain text of a report, after a real Markdown parser found nothing else in it."""
    plain = []
    for block in MarkdownIt("commonmark").parse(markdown):
        assert block.type not in ("html_block", "fence", "code_block"), block.content
        for part in block.children or ():
            allowed = ("text", "code_inline", "strong_open", "strong_close")
            assert part.type in allowed, (part.type, block.content)
            plain += [part.content] if part.type == "text" else []
    return "\n".join(plain)


@pytest.mark.parametrize("text", HOSTILE)
def test_scanner_text_stays_text(gate: Gate, text: str) -> None:
    gate.configure("semgrep", "trivy")
    finding = semgrep_finding() | {"check_id": text, "path": text}
    gate.tool("semgrep", CLEAN["semgrep"] | {"results": [finding], "version": text})
    gate.tool("trivy", trivy_report(trivy_vuln(PkgName=text)))
    shown = report(gate, gate.scan())
    assert shown.startswith("# Release gate: FAIL\n")
    assert len(re.findall("^# ", shown, re.M)) == 1
    assert "\u202e" not in shown
    # GitHub also makes links of bare addresses and @names, which are plain text to CommonMark.
    assert not re.search(r"[`<\[\]@|\\]|evil|alert|exe", outside_code(shown))


@pytest.mark.parametrize("text", HOSTILE)
def test_policy_text_stays_text(gate: Gate, text: str) -> None:
    """Anyone can build an unsigned bundle, so its policy is no more to be trusted."""
    risk = {"id": "CVE-2024-0001", "package": "badlib", "reason": f"a\n\n{text}\n\n# b",
            "approver": f"a\n\n{text}\n\n# b", "expires": "2099-01-31"}
    gate.configure("trivy", policy={"accepted_risks": [risk]}, policy_version=f"1\n\n{text}")
    gate.tool("trivy", trivy_report(trivy_vuln()))
    shown = report(gate, gate.scan())
    assert len(re.findall("^# ", shown, re.M)) == 1
    assert not re.search(r"[`<\[\]@|\\]|evil|alert|exe", outside_code(shown))


def test_says_who_accepted_what(gate: Gate) -> None:
    risk = {"id": "CVE-2024-0001", "package": "badlib", "reason": "Not reachable.",
            "approver": "Jane Doe", "expires": "2099-01-31"}
    gate.configure("trivy", policy={"accepted_risks": [risk]})
    gate.tool("trivy", trivy_report(trivy_vuln()))
    shown = report(gate, gate.scan())
    assert shown.startswith("# Release gate: WARNING_ACCEPTED")
    for part in ("CVE-2024-0001 in badlib", "Jane Doe", "until 2099-01-31", "Not reachable."):
        assert part in shown
    assert "not proof" in shown


def test_the_command_can_be_told_apart_from_another(gate: Gate) -> None:
    config = gate.configure("trivy")
    config["scanners"][0]["command"].append("two words")
    gate.write_config()
    assert "'two words'" in report(gate, gate.scan())


def test_advisory_scanner_is_called_advisory(gate: Gate) -> None:
    config = gate.configure("trivy", "semgrep")
    config["scanners"][1]["required"] = False
    gate.write_config()
    gate.tool("semgrep", CLEAN["semgrep"] | {"results": [semgrep_finding()]})
    shown = report(gate, gate.scan())
    assert "# Release gate: PASS" in shown
    assert "## semgrep: FAIL (advisory, does not block)" in shown


def test_a_bundle_that_does_not_add_up_gets_no_report(gate: Gate) -> None:
    gate.configure("trivy")
    outcome = gate.scan()
    outcome.bundle.write_bytes(outcome.bundle.read_bytes()[:-40])
    target = gate.root / "report.md"
    done = gate.run("report", str(outcome.bundle), "-o", str(target))
    assert done.returncode == 1 and "Traceback" not in done.stderr
    assert done.stdout == "" and not target.exists()


def test_a_flood_of_findings_is_cut_and_counted(gate: Gate) -> None:
    gate.configure("semgrep")
    many = [semgrep_finding() | {"check_id": f"rule-{n}" + "x" * 3000} for n in range(500)]
    gate.tool("semgrep", json.dumps(CLEAN["semgrep"] | {"results": many}))
    shown = report(gate, gate.scan())
    assert "Blocking (500)" in shown and "and 400 more" in shown
    assert len(shown) < 200_000  # GitHub shows no summary over 1 MiB
