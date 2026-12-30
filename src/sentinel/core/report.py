"""Turns what a bundle says into Markdown that a person can read.

Nearly every text in a bundle was written by a scanner, about code nobody trusts yet, and the
report is shown on web pages. So each one goes into a code span, where Markdown, HTML, links
and @names mean nothing.
"""

import re
import shlex
from collections.abc import Iterable
from datetime import UTC, datetime

from sentinel.core.parsers.base import clean
from sentinel.core.verifier import Contents
from sentinel.models.finding import AcceptedFinding, Finding
from sentinel.models.pdr import Decision, PolicyDecisionRecord

MAX_ITEMS = 100
MAX_LENGTH = 1_000

_MEANING = {
    Decision.PASS: "Nothing at or above the policy's threshold was found. "
    "The release may go ahead.",
    Decision.WARNING_ACCEPTED: "Every finding at or above the policy's threshold was accepted by "
    "a named person or document. The release may go ahead.",
    Decision.FAIL: "The release is blocked.",
}


def render(contents: Contents) -> str:
    """The report. `contents` comes from `check_contents`, so it is known to add up."""
    first = contents.pdrs[0]
    lines = [
        f"# Release gate: {contents.verdict}",
        "",
        _MEANING[contents.verdict],
        "",
        "> **This report is not proof.** The bundle is consistent, but nobody checked here who "
        "made it. Run `sentinel verify` with `--identity` and `--issuer`, or with `--key`.",
        "",
        f"- Scanned: {_code(first.target)}",
        f"- Its hash: {_code(first.input_hash)} ({_code(first.input_hash_kind)})",
        f"- Decided: {_time(first.timestamp)}",
        f"- Policy: version {_code(first.policy_version)}, "
        f"SHA-256 {_code(contents.policy_sha256)}",
    ]
    for pdr in contents.pdrs:
        lines += ["", *_record(pdr, pdr.scanner in contents.required)]
    return "\n".join(lines) + "\n"


def _record(pdr: PolicyDecisionRecord, required: bool) -> list[str]:
    advisory = "" if required else " (advisory, does not block)"
    lines = [
        f"## {pdr.scanner}: {pdr.decision}{advisory}",
        "",
        f"- Why: {_code(pdr.reason)}",
        f"- Version: {_code(pdr.tool_version) if pdr.tool_version else 'not stated'}",
    ]
    if pdr.database_date:
        lines.append(f"- Vulnerability data of: {_time(pdr.database_date)}")
    lines += [
        f"- Command: {_code(shlex.join(pdr.command))}, exit code {pdr.exit_code}",
        f"- Raw report: {_code(pdr.evidence_path)}, SHA-256 {_code(pdr.evidence_sha256)}",
    ]
    lines += _section("Blocking", map(_finding, pdr.over_threshold))
    lines += _section("Accepted", map(_accepted, pdr.accepted))
    lines += _section("Notes", map(_code, pdr.notes))
    return lines


def _section(title: str, items: Iterable[str]) -> list[str]:
    items = list(items)
    if not items:
        return []
    lines = ["", f"### {title} ({len(items)})", "", *(f"- {item}" for item in items[:MAX_ITEMS])]
    if len(items) > MAX_ITEMS:
        lines.append(f"- and {len(items) - MAX_ITEMS} more, listed in the record in the bundle")
    return lines


def _finding(finding: Finding) -> str:
    return f"{finding.severity}: {_code(finding)}"


def _accepted(accepted: AcceptedFinding) -> str:
    until = f", until {accepted.expires}" if accepted.expires else ""
    source = f", in {_code(accepted.document)}" if accepted.document else ""
    return (
        f"{_finding(accepted.finding)}, accepted by {_code(accepted.accepted_by)}{until}{source}. "
        f"Reason: {_code(accepted.reason)}"
    )


def _time(moment: datetime) -> str:
    return f"{moment.astimezone(UTC):%Y-%m-%d %H:%M} UTC"


def _code(value: object) -> str:
    """One line in a code span. Its fence is longer than any run of backticks inside it."""
    text = clean(value)
    if len(text) > MAX_LENGTH:
        text = f"{text[:MAX_LENGTH]}... (cut)"
    if not text:
        return "(empty)"
    fence = "`" * (1 + max((len(run) for run in re.findall("`+", text)), default=0))
    return f"{fence} {text} {fence}" if "`" in text else f"{fence}{text}{fence}"
