from enum import StrEnum

from pydantic import AwareDatetime, BaseModel, ConfigDict

from sentinel.models.finding import AcceptedFinding, Finding


class Decision(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING_ACCEPTED = "WARNING_ACCEPTED"


PDR_SCHEMA_VERSION = "4"


class PolicyDecisionRecord(BaseModel):
    """Immutable Policy Decision Record (Rule B).

    Says what was scanned, under which policy, what was decided and why. No field has a
    default, so a record cannot be written with part of the story missing.

    Attributes:
        input_hash: Hash of what was scanned; `input_hash_kind` says how it was computed.
        input_hash_kind: See `sentinel.core.hashing.hash_target`. "reference-only" means
            the hash covers the image *name*, not its content.
        policy_version: The version label written in sentinel.yaml.
        policy_sha256: Digest of the policy files that judged this scan (policy/ in the bundle).
        evidence_path: Raw scanner output in the bundle.
        evidence_sha256: SHA-256 of that file.
        database_date: When the vulnerability data that the scanner used was made. None if it
            uses none, or didn't say.
        exit_code: What the scanner exited with. It only tells "ran" from "broke".
        finding_count: Everything the scanner reported, below the threshold or not, plus the
            dependency files that it should have read and didn't, and data that is too old.
        over_threshold: Findings that block the release.
        accepted: Findings that would block, but were accepted by a named person or VEX author.
        notes: Anything a reader should know, e.g. files the scanner could not parse.
        reason: The decision in one plain sentence.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str
    scanner: str
    scanner_type: str
    tool_version: str | None
    command: tuple[str, ...]
    exit_code: int
    database_date: AwareDatetime | None
    target: str
    input_hash: str
    input_hash_kind: str
    policy_version: str
    policy_sha256: str
    evidence_path: str
    evidence_sha256: str
    decision: Decision
    reason: str
    finding_count: int
    over_threshold: tuple[Finding, ...]
    accepted: tuple[AcceptedFinding, ...]
    notes: tuple[str, ...]
    timestamp: AwareDatetime  # UTC
