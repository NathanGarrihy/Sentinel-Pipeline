"""One scanner finding in Sentinel's own terms, whichever tool reported it."""

from datetime import date
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict


class Severity(StrEnum):
    """Severity scale shared by all scanners, least to most serious."""

    UNKNOWN = "unknown"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    def reaches(self, threshold: "Severity") -> bool:
        """True if a finding of this severity counts against the threshold.

        UNKNOWN always counts: a finding nobody could rate is not a harmless one.
        """
        order = list(Severity)
        return self is Severity.UNKNOWN or order.index(self) >= order.index(threshold)


class Finding(BaseModel):
    """A single finding.

    Attributes:
        id: What the scanner calls it (a CVE, a rule id, a check id).
        severity: Mapped to the shared scale; UNKNOWN if the scanner gave none.
        package: The package name, or the file path for findings that are not about a package.
        version: Installed version, for packages.
        purl: Package URL, for packages. VEX statements are matched on it.
        aliases: Other ids for the same problem (e.g. a GHSA id for a CVE).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    severity: Severity
    package: str = ""
    version: str = ""
    purl: str = ""
    aliases: tuple[str, ...] = ()

    def __str__(self) -> str:
        where = f"{self.package} {self.version}".strip()
        name = self.id or "unidentified finding"
        return f"{name} in {where}" if where else name


class AcceptedFinding(BaseModel):
    """A finding over the threshold that does not block, and who took responsibility for that."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    finding: Finding
    source: Literal["accepted_risk", "vex"]
    accepted_by: str
    reason: str
    expires: date | None = None
    document: str | None = None  # the VEX file, for source="vex"
