"""What is signed about an image: the code it was built from, and what the gate said about it."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from sentinel.models.pdr import Decision

# Says that the content is a ReleaseStatement: the --type of `cosign attest`
STATEMENT_TYPE = "https://github.com/NathanGarrihy/Sentinel-Pipeline/release-statement/v1"

Sha256 = Annotated[str, Field(pattern=r"\A[0-9a-f]{64}\z")]


class ReleaseStatement(BaseModel):
    """Ties an image to the evidence about the code that it was built from.

    Whoever builds the image signs this and attaches it to the image, and so vouches for the one
    thing that no file can show: that the image comes from this code. The rest is in the evidence
    bundle too, and must agree with it. No field has a default, as in a PolicyDecisionRecord.

    Attributes:
        commit: The commit that was scanned, and that the image was built from.
        evidence_sha256: SHA-256 of the evidence bundle, which is the whole zip file.
        verdict: What the gate said.
        policy_sha256: Digest of the policy that judged.
        input_hash: Hash of what was scanned; `input_hash_kind` says how it was computed.
        input_hash_kind: See `sentinel.core.hashing.hash_target`.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    commit: Annotated[str, Field(pattern=r"\A([0-9a-f]{40}|[0-9a-f]{64})\z")]
    evidence_sha256: Sha256
    verdict: Decision
    policy_sha256: Sha256
    input_hash: Sha256
    input_hash_kind: str
