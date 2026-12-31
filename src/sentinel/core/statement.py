"""Makes the statement that is signed about an image. See `ReleaseStatement`."""

from sentinel.core.hashing import sha256_hex
from sentinel.core.verifier import Contents
from sentinel.models.statement import ReleaseStatement


def make_statement(bundle: bytes, contents: Contents, commit: str) -> ReleaseStatement:
    """What an image built from `commit` can say about itself.

    Args:
        bundle:   The evidence bundle, byte for byte.
        contents: What it says, from `check_contents`.
        commit:   The full id of the commit that was scanned.

    Raises:
        pydantic.ValidationError: If `commit` is not a full commit id.
    """
    record = contents.pdrs[0]  # all are about the same target, see `check_contents`
    return ReleaseStatement(
        commit=commit,
        evidence_sha256=sha256_hex(bundle),
        verdict=contents.verdict,
        policy_sha256=contents.policy_sha256,
        input_hash=record.input_hash,
        input_hash_kind=record.input_hash_kind,
    )
