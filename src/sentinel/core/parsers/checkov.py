"""Checkov output parser.

Checkov exit code contract:
    0  — all checks passed (or soft-fail is on)
    1  — one or more checks failed (policy verdict, not an error)

Checkov emits a single JSON object, or an array with one object per framework.
When it finds nothing it knows how to check, it emits only the counters:
{"passed": 0, "failed": 0, ...}. All three forms are handled.

Checkov only knows severities with a Prisma Cloud key. Without one `severity` is null,
which counts as UNKNOWN, so every failed check is over any threshold.
"""

from typing import Any

from sentinel.core.parsers.base import (
    ParsedOutput,
    ReportError,
    clean,
    expect_dict,
    expect_list,
    objects,
    read_report,
    severity,
)
from sentinel.models.finding import Finding


class CheckovParser:
    """Parses `checkov --output json` output into a structured summary."""

    def parse(self, stdout: str, exit_code: int) -> ParsedOutput:
        return read_report("checkov", stdout, exit_code, self._extract)

    def _extract(self, data: Any) -> ParsedOutput:
        entries = data if isinstance(data, list) else [data]
        if not entries:
            raise ReportError("not a checkov report")

        findings: list[Finding] = []
        skipped: list[str] = []
        checked = False
        version = ""
        for entry in entries:
            entry = expect_dict(entry, "report")
            summary = expect_dict(entry.get("summary", entry), "summary")
            version = clean(summary.get("checkov_version")) or version
            if "results" not in entry and entry.get("failed") == 0 and "passed" in entry:
                continue  # counters only: no file checkov knows how to check
            checked = True
            results = expect_dict(entry.get("results"), "'results'")
            unparsed = expect_list(results, "parsing_errors", optional=True)
            if unparsed:
                raise ReportError(f"scan incomplete, could not parse: {clean(unparsed)}")
            findings += [_finding(check) for check in objects(results, "failed_checks")]
            skipped += [
                f"{clean(check.get('check_id'))} ({_path(check)})"
                for check in objects(results, "skipped_checks", optional=True)
            ]

        notes = [f"checks skipped by code comments: {', '.join(skipped)}"] if skipped else []
        if not checked:
            notes.append("nothing to check: no file of a kind that checkov knows")
        return ParsedOutput(
            findings=tuple(findings),
            notes=tuple(notes),
            tool_version=version or None,
        )


def _finding(check: dict[str, Any]) -> Finding:
    return Finding(
        id=clean(check.get("check_id")),
        severity=severity(check.get("severity")),
        package=_path(check),
    )


def _path(check: dict[str, Any]) -> str:
    """The file, relative to the scanned folder (checkov writes "/main.tf")."""
    return clean(check.get("file_path")).lstrip("/")
