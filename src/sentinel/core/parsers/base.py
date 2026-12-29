"""Base types for scanner output parsers.

Every scanner parser must implement ScannerParser and return a ParsedOutput.
The decision logic in pdr_factory.py depends only on these types — parsers
are interchangeable as long as they satisfy the Protocol.
"""

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from sentinel.models.finding import Finding, Severity


@dataclass(frozen=True, slots=True)
class ParsedOutput:
    """Structured summary of a scanner's stdout.

    Attributes:
        findings: Findings, vulnerabilities, or failed checks.
            None does not automatically mean PASS — check `is_error` first.
        notes: Things a reader of the record should know, such as skipped files.
        tool_version: The scanner's version, if its report states it.
        parse_error: Why no verdict can be drawn (crashed, no JSON, wrong shape,
            incomplete scan). None when the report is usable.
        files_read: Path → type of each file the scanner says it read completely.
            None if its report doesn't say.
        packages: Path → names of the packages it found in each of those files.
    """

    findings: tuple[Finding, ...] = ()
    notes: tuple[str, ...] = ()
    tool_version: str | None = None
    parse_error: str | None = None
    files_read: Mapping[str, str] | None = None
    packages: Mapping[str, frozenset[str]] = field(default_factory=dict)

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    @property
    def is_error(self) -> bool:
        return self.parse_error is not None


class ScannerParser(Protocol):
    """Protocol that every scanner parser must satisfy.

    Implementing this Protocol (rather than inheriting from a base class)
    keeps parsers loosely coupled and makes mock injection in tests trivial.
    """

    def parse(self, stdout: str, exit_code: int) -> ParsedOutput:
        """Parse scanner stdout into a structured summary.

        Args:
            stdout:    The raw stdout string captured by the executor.
            exit_code: The process exit code. Used only to tell "ran" from "broke".

        Returns:
            A ParsedOutput describing what the scanner found or why it failed.
        """
        ...


class ReportError(ValueError):
    """The scanner's report cannot be trusted as a complete scan."""


def read_report(
    tool: str, stdout: str, exit_code: int, extract: Callable[[Any], ParsedOutput]
) -> ParsedOutput:
    """Run `extract` on the scanner's JSON, turning every way it can go wrong into a parse_error.

    The scanners exit 0 or 1 when they ran (1 only if told to signal findings that way).
    Trivy also exits 1 when it breaks, so an exit 1 that comes without findings is an error.
    """
    if exit_code not in (0, 1):
        return ParsedOutput(parse_error=f"{tool} exited with error code {exit_code}")
    if not stdout.strip():
        return ParsedOutput(parse_error=f"{tool} produced no output (exit code {exit_code})")
    try:
        stdout.encode("utf-8")  # fails if the executor had to escape stray bytes
        parsed = extract(json.loads(stdout))
    except (ValueError, TypeError, LookupError, AttributeError, RecursionError) as exc:
        return ParsedOutput(parse_error=f"failed to parse {tool} output: {clean(exc)}")
    if exit_code == 1 and not parsed.findings:
        return ParsedOutput(parse_error=f"{tool} exited with error code 1 and no findings")
    return parsed


def expect_dict(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ReportError(f"{what} is not an object")
    return value


def expect_list(data: dict[str, Any], key: str, *, optional: bool = False) -> list[Any]:
    """Return the list at `key`. With `optional`, a missing or null value is an empty list."""
    value = data.get(key)
    if value is None and optional:
        return []
    if not isinstance(value, list):
        raise ReportError(f"'{key}' is not a list")
    return value


def objects(data: dict[str, Any], key: str, *, optional: bool = False) -> list[dict[str, Any]]:
    """Like expect_list, but every element must be an object."""
    items = expect_list(data, key, optional=optional)
    return [expect_dict(item, f"an entry of '{key}'") for item in items]


def clean(value: object) -> str:
    """Scanner text made safe to print and store: one line, no control or invisible characters."""
    if value is None:
        return ""
    text = str(value).encode("utf-8", "replace").decode("utf-8")
    return "".join(c if c.isprintable() else " " for c in text).strip()


_SEVERITIES = {
    "LOW": Severity.LOW,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
    "CRITICAL": Severity.CRITICAL,
    # Semgrep's older names
    "INFO": Severity.LOW,
    "WARNING": Severity.MEDIUM,
    "ERROR": Severity.HIGH,
}


def severity(value: object) -> Severity:
    """Map a scanner's severity name; anything unrecognised is UNKNOWN, which always counts."""
    return _SEVERITIES.get(str(value).upper(), Severity.UNKNOWN)
