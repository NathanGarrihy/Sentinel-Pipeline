"""Trivy output parser.

Trivy exit code contract:
    0  — scan completed, with or without findings (unless --exit-code is given)
    1  — trivy itself errored, or findings are present and --exit-code 1 was given.
         read_report() tells them apart: an exit 1 with no findings is an error.

Findings live in each entry of data["Results"], under four keys. `trivy fs` looks for
secrets as well as vulnerabilities by default, so reading only "Vulnerabilities" would
miss a leaked key. A clean report has "Results" null, empty or absent.

An entry of class "lang-pkgs" is a dependency file that trivy read, listed even when it is
clean. A file it doesn't understand is left out without a word.
"""

import json
from datetime import datetime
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


class TrivyParser:
    """Parses `trivy image|fs --format json` output into a structured summary."""

    def parse(self, stdout: str, exit_code: int) -> ParsedOutput:
        return read_report("trivy", stdout, exit_code, self._extract)

    def _extract(self, data: Any) -> ParsedOutput:
        report = expect_dict(data, "report")
        if "SchemaVersion" not in report and "Results" not in report:
            raise ReportError("not a trivy report")

        findings: list[Finding] = []
        for result in objects(report, "Results", optional=True):
            findings += [_vulnerability(v) for v in _section(result, "Vulnerabilities")]
            findings += [_other(s, "RuleID", result) for s in _section(result, "Secrets")]
            findings += [_other(li, "Name", result) for li in _section(result, "Licenses")]
            findings += [
                _other(m, "ID", result)
                for m in _section(result, "Misconfigurations")
                if m.get("Status") != "PASS"
            ]

        about = report.get("Trivy")
        version = clean(about.get("Version")) if isinstance(about, dict) else ""
        read = {
            clean(result.get("Target")): result
            for result in objects(report, "Results", optional=True)
            if result.get("Class") == "lang-pkgs" and _is_complete(result)
        }
        return ParsedOutput(
            findings=tuple(findings),
            tool_version=version or None,
            files_read={path: clean(result.get("Type")) for path, result in read.items()},
            packages={
                path: frozenset(clean(p.get("Name")) for p in _section(result, "Packages"))
                for path, result in read.items()
            },
        )


def database_date(answer: bytes) -> datetime | None:
    """When the vulnerability data was made, from `trivy version --format json`.

    None if it doesn't say, which it doesn't if there is no database.
    """
    try:
        made = datetime.fromisoformat(json.loads(answer)["VulnerabilityDB"]["UpdatedAt"])
    except (ValueError, TypeError, LookupError, RecursionError):
        return None
    return made if made.tzinfo else None


def _is_complete(result: dict[str, Any]) -> bool:
    """False for a pom.xml with a dependency whose version trivy could not work out.

    Without a version nothing was looked up. Other formats also list packages without one, but
    those are the project's own.
    """
    return result.get("Type") != "pom" or all(
        package.get("Version") or package.get("Relationship") == "root"
        for package in _section(result, "Packages")
    )


def _section(result: dict[str, Any], key: str) -> list[dict[str, Any]]:
    return objects(result, key, optional=True)


def _vulnerability(vuln: dict[str, Any]) -> Finding:
    # A GHSA id names the same flaw as the CVE. Debian or Red Hat advisory ids do not: one of
    # those covers many CVEs, so excusing one flaw by it would excuse the others.
    vendor_ids = [clean(value) for value in expect_list(vuln, "VendorIDs", optional=True)]
    identifier = expect_dict(vuln.get("PkgIdentifier") or {}, "PkgIdentifier")
    return Finding(
        id=clean(vuln.get("VulnerabilityID")),
        severity=severity(vuln.get("Severity")),
        package=clean(vuln.get("PkgName")),
        version=clean(vuln.get("InstalledVersion")),
        purl=clean(identifier.get("PURL")),
        aliases=tuple(alias for alias in vendor_ids if alias.startswith("GHSA-")),
    )


def _other(item: dict[str, Any], id_key: str, result: dict[str, Any]) -> Finding:
    """A finding about a file rather than a package."""
    return Finding(
        id=clean(item.get(id_key)),
        severity=severity(item.get("Severity")),
        package=clean(result.get("Target")),
    )
