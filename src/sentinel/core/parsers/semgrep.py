"""Semgrep output parser.

Semgrep exit code contract:
    0  — scan completed (with or without findings, unless --error is given)
    1  — findings present, with --error
    2+ — fatal error (config error, parse failure, OOM, etc.)

Findings live at: data["results"] (list of finding objects).
data["errors"] lists what could not be scanned. Code that semgrep could not parse is recorded
as a note. Everything else means the scan is incomplete, whatever level semgrep gives it: a
rule that timed out or ran out of memory on a file is only a "warn", with exit code 0.
"""

from typing import Any

from sentinel.core.parsers.base import (
    ParsedOutput,
    ReportError,
    clean,
    expect_dict,
    objects,
    read_report,
    severity,
)
from sentinel.models.finding import Finding

_UNPARSED_CODE = {"PartialParsing", "Syntax error", "Lexical error", "Other syntax error"}


class SemgrepParser:
    """Parses `semgrep scan --json` output into a structured summary."""

    def parse(self, stdout: str, exit_code: int) -> ParsedOutput:
        return read_report("semgrep", stdout, exit_code, self._extract)

    def _extract(self, data: Any) -> ParsedOutput:
        report = expect_dict(data, "report")
        results = objects(report, "results")
        problems = objects(report, "errors", optional=True)
        if any(p.get("level") != "warn" or _kind(p) not in _UNPARSED_CODE for p in problems):
            raise ReportError(f"scan incomplete: {_describe(problems)}")

        notes = [f"partly unchecked, could not parse: {_describe(problems)}"] if problems else []
        paths = report.get("paths")
        files_read = None
        if isinstance(paths, dict) and isinstance(paths.get("scanned"), list):
            notes.append(f"files scanned: {len(paths['scanned'])}")
            files_read = {clean(path): "" for path in paths["scanned"]}

        return ParsedOutput(
            findings=tuple(_finding(result) for result in results),
            notes=tuple(notes),
            tool_version=clean(report.get("version")) or None,
            files_read=files_read,
        )


def _finding(result: dict[str, Any]) -> Finding:
    extra = expect_dict(result.get("extra", {}), "extra")
    return Finding(
        id=clean(result.get("check_id")),
        severity=severity(extra.get("severity")),
        package=clean(result.get("path")),
    )


def _kind(problem: dict[str, Any]) -> str:
    """The error's type: semgrep writes "Timeout" but ["PartialParsing", [locations]]."""
    kind = problem.get("type")
    return clean(kind[0] if isinstance(kind, list) else kind)


def _describe(problems: list[dict[str, Any]]) -> str:
    return ", ".join(f"{_kind(p)} {clean(p.get('path'))}".strip() for p in problems)
