"""Configuration for Sentinel.

Validates the content of sentinel.yaml into strict Pydantic models: scanners and their
commands, the policy that judges their findings, and signing. Unknown keys are rejected
everywhere, because a misspelt setting that is ignored is a weaker gate nobody notices.

Reading the files is the job of policy.py.
"""

from datetime import date, datetime
from enum import StrEnum
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
)
from ruamel.yaml import YAML

from sentinel.models.finding import Severity

NonBlank = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class StrictModel(BaseModel):
    """Immutable, and refuses keys it does not know."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class ScannerType(StrEnum):
    """Categories of security scanners Sentinel can orchestrate."""

    SAST = "sast"
    SCA = "sca"
    IAC = "iac"
    SBOM = "sbom"


class ScannerConfig(StrictModel):
    """Definition of a single scanner tool.

    Attributes:
        name: Which parser reads the output (e.g. "semgrep"). Also used in file names in
            the bundle, so it is limited to lower-case letters, digits, "-" and "_".
        command: The full command as a list of arguments.
        type: What kind of scan this performs (sast, sca, iac, sbom).
        required: If True, pre-flight fails when this tool is missing and a FAIL blocks the
            release. If False the scanner is advisory: its FAIL is recorded but does not block.
        timeout_seconds: The scanner is killed after this long, and that is a FAIL.
    """

    name: Annotated[str, Field(pattern=r"\A[a-z0-9][a-z0-9_-]{0,63}\z")]
    command: list[str]
    type: ScannerType
    required: bool = True
    timeout_seconds: Annotated[int, Field(strict=True, ge=1, le=86_400)] = 300

    @field_validator("command")
    @classmethod
    def command_must_not_be_empty(cls, v: list[str]) -> list[str]:
        """Reject scanner definitions with an empty command list."""
        if not v:
            msg = "Scanner command list must not be empty"
            raise ValueError(msg)
        return v


class SigningConfig(StrictModel):
    """Configuration for the artifact signing tool.

    Attributes:
        tool: Name of the signing binary (cosign, or a wrapper that takes its arguments).
        required: If True, pre-flight fails when the tool is missing.
    """

    tool: str
    required: bool = True


class Thresholds(StrictModel):
    """Lowest severity that blocks, per scanner type. Findings of unknown severity always block."""

    sast: Severity = Severity.HIGH
    sca: Severity = Severity.HIGH
    iac: Severity = Severity.HIGH
    sbom: Severity = Severity.HIGH

    @field_validator("*")
    @classmethod
    def must_be_a_real_severity(cls, v: Severity) -> Severity:
        """UNKNOWN is what we call a missing rating; it is not a level to set."""
        if v is Severity.UNKNOWN:
            msg = "must be low, medium, high or critical"
            raise ValueError(msg)
        return v


class AcceptedRisk(StrictModel):
    """A named person accepts one finding in one place until a given day.

    Attributes:
        id: The finding's id or an alias of it, exactly.
        package: The package name, or the file path for findings that are not about a package.
        reason: Why this is acceptable.
        approver: Who takes responsibility.
        expires: Last day (UTC) the acceptance holds.
    """

    id: NonBlank
    package: NonBlank
    reason: NonBlank
    approver: NonBlank
    expires: date

    @field_validator("expires", mode="before")
    @classmethod
    def must_be_a_calendar_date(cls, v: Any) -> date:
        """Only YYYY-MM-DD. Pydantic would also take a bare number and read it as a timestamp."""
        if isinstance(v, date) and not isinstance(v, datetime):
            return v
        if isinstance(v, str):
            return date.fromisoformat(v)
        msg = "must be a date like 2027-01-31"
        raise ValueError(msg)


class VexConfig(StrictModel):
    """Which VEX documents may excuse a finding.

    Attributes:
        files: OpenVEX 0.2.0 documents, relative to sentinel.yaml.
        trusted_authors: Exact `author` values that are believed.
        require_proof: Also demand ProveIt markers and the evidence file they point to.
    """

    files: list[NonBlank] = []
    trusted_authors: list[NonBlank] = []
    require_proof: bool = False


class PolicyConfig(StrictModel):
    """How findings are judged. The defaults block on HIGH and accept nothing.

    Attributes:
        max_database_age_days: Block if a scanner's vulnerability data is older than this, or
            of unknown age. None: only note its date.
    """

    fail_on: Thresholds = Thresholds()
    accepted_risks: list[AcceptedRisk] = []
    vex: VexConfig = VexConfig()
    max_database_age_days: Annotated[int, Field(strict=True, ge=1)] | None = None


class SentinelConfig(StrictModel):
    """Root configuration model for Sentinel.

    Parsed from sentinel.yaml. Contains the list of scanners
    to run and the signing tool to use for evidence bundles.

    Attributes:
        version: Config schema version string.
        policy_version: Version of the policy ruleset applied during scanning.
            Recorded in every PDR so auditors can trace decisions back to the
            exact rules in force at the time. Intentionally separate from
            `version` — bumping the config format must not silently alter
            historical PDR policy references.
        scanners: List of scanner tool definitions.
        signing: Signing tool configuration.
        policy: Thresholds, accepted risks and VEX documents.
    """

    version: str
    policy_version: str
    scanners: list[ScannerConfig]
    signing: SigningConfig
    policy: PolicyConfig = PolicyConfig()

    @field_validator("scanners")
    @classmethod
    def must_have_at_least_one_scanner(cls, v: list[ScannerConfig]) -> list[ScannerConfig]:
        """Reject configs with zero scanners defined."""
        if not v:
            msg = "At least one scanner must be defined"
            raise ValueError(msg)
        return v

    @field_validator("scanners")
    @classmethod
    def one_must_be_able_to_block(cls, v: list[ScannerConfig]) -> list[ScannerConfig]:
        """With only advisory scanners the gate would say PASS to everything."""
        if v and not any(scanner.required for scanner in v):
            msg = "At least one scanner must be required, or nothing can ever block"
            raise ValueError(msg)
        return v

    @field_validator("scanners")
    @classmethod
    def names_must_be_unique(cls, v: list[ScannerConfig]) -> list[ScannerConfig]:
        """Two scanners with one name would overwrite each other's evidence."""
        names = [scanner.name for scanner in v]
        if len(names) != len(set(names)):
            msg = "Scanner names must be unique"
            raise ValueError(msg)
        return v


class ConfigNotFoundError(FileNotFoundError):
    """Raised when sentinel.yaml does not exist at the expected path."""


class ConfigParseError(ValueError):
    """Raised when sentinel.yaml is not valid YAML or does not match the schema."""


def parse_config(data: bytes) -> SentinelConfig:
    """Validate the content of a sentinel.yaml file.

    Raises:
        ConfigParseError: If the YAML is malformed or doesn't match the schema. The message
            names each setting that is wrong.
    """
    try:
        raw = YAML(typ="safe").load(data)
    except Exception as e:
        msg = f"not valid YAML: {e}"
        raise ConfigParseError(msg) from e

    if not isinstance(raw, dict) or not isinstance(raw.get("sentinel"), dict):
        msg = "must contain a top-level 'sentinel' key with settings under it"
        raise ConfigParseError(msg)

    try:
        return SentinelConfig.model_validate(raw["sentinel"])
    except ValidationError as e:
        problems = [
            f"  {'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
            for error in e.errors()
        ]
        raise ConfigParseError("\n".join(["invalid settings", *problems])) from e
