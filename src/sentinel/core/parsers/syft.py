"""Syft output parser.

Syft is an SBOM generator, not a vulnerability or policy checker. It has no
concept of "findings" — success means it produced a valid SBOM; failure means
it could not generate one (target not found, unsupported format, etc.).

Exit code contract:
    0  — SBOM generated successfully
    non-zero — syft encountered an error

The number of packages is noted: an empty SBOM is legal, but worth a look.
"""

from typing import Any

from sentinel.core.parsers.base import (
    ParsedOutput,
    clean,
    expect_dict,
    expect_list,
    read_report,
)


class SyftParser:
    """Parses `syft scan --output json` output into a structured summary."""

    def parse(self, stdout: str, exit_code: int) -> ParsedOutput:
        # Never has findings, so read_report() treats exit 1 as the error it is.
        return read_report("syft", stdout, exit_code, self._extract)

    def _extract(self, data: Any) -> ParsedOutput:
        report = expect_dict(data, "report")
        artifacts = expect_list(report, "artifacts")
        about = report.get("descriptor")
        version = clean(about.get("version")) if isinstance(about, dict) else ""
        return ParsedOutput(
            notes=(f"packages listed: {len(artifacts)}",), tool_version=version or None
        )
