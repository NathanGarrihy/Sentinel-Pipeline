"""Does this evidence belong to this image?

An image doesn't show which code it was built from. So whoever builds it signs a statement about
it, which names the evidence bundle (see `ReleaseStatement`). `check_image` asks two things:

    1. Did the expected signer sign the image?
    2. Did the same signer attach a statement to it that names this very bundle?

Whether the bundle is genuine, and whether its gate let the code through, is for verifier.py.

Cosign checks the signatures. What it then prints is read with care: up to version 3.1.5 it can
check one payload of an envelope and print another one beside it (GHSA-m887-h3mp-ww97).
"""

import base64
import json
import re
from typing import Any

from sentinel.core.executor import ExecutorProtocol
from sentinel.core.hashing import sha256_hex
from sentinel.core.parsers.base import clean
from sentinel.core.statement import make_statement
from sentinel.core.verifier import Contents, cause
from sentinel.models.pdr import Decision
from sentinel.models.statement import STATEMENT_TYPE, ReleaseStatement

# A name, maybe with a host, and a digest. No tag: it could name another image a moment later, or
# say something else than the digest beside it.
_IMAGE = re.compile(
    r"(?:[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]+)?/)?[a-z0-9][a-z0-9._/-]*@sha256:([0-9a-f]{64})"
)
_ENVELOPE_PARTS = {"payloadType", "payload", "signatures"}
_IN_TOTO = "application/vnd.in-toto+json"


class AdmissionError(Exception):
    """The image may not be deployed on the strength of this evidence."""


def check_image(
    image: str,
    bundle: bytes,
    contents: Contents,
    executor: ExecutorProtocol,
    signer_options: list[str],
) -> ReleaseStatement:
    """Check that the signer vouches for the image, and says that it rests on this bundle.

    Args:
        image:          The image, by digest.
        bundle:         The evidence bundle, byte for byte.
        contents:       What it says, from `check_bundle`.
        executor:       Runs cosign.
        signer_options: The cosign options that say who must have signed.

    Returns:
        The statement that ties the image to the bundle.

    Raises:
        AdmissionError: At the first thing that does not hold.
    """
    by_digest = _IMAGE.fullmatch(image)
    if not by_digest:
        raise AdmissionError("name the image by digest and without a tag: NAME@sha256:...")
    signed = executor.execute(["cosign", "verify", *signer_options, image])
    if signed.exit_code != 0:
        raise AdmissionError(f"the signature of the image does not hold: {cause(signed.stderr)}")
    stated = executor.execute(
        ["cosign", "verify-attestation", "--type", STATEMENT_TYPE, *signer_options, image]
    )
    if stated.exit_code != 0:
        raise AdmissionError(f"the image has no statement by this signer: {cause(stated.stderr)}")

    # One line for each statement by this signer
    lines = [line for line in stated.stdout.split("\n") if line.strip()]
    statements = [_read(line, by_digest[1]) for line in lines]
    for statement in statements:
        # Or whoever brings the evidence could pick the one that suits them.
        if statement.verdict == Decision.FAIL:
            raise AdmissionError(
                "the signer also says that the gate said FAIL about this image: see the evidence "
                f"with the SHA-256 {statement.evidence_sha256}"
            )
    evidence = sha256_hex(bundle)
    about_this = [s for s in statements if s.evidence_sha256 == evidence]
    if not about_this:
        named = ", ".join(sorted({s.evidence_sha256 for s in statements})) or "none"
        raise AdmissionError(
            f"the image rests on other evidence. The SHA-256 of this one is {evidence}, and the "
            f"image names {named}"
        )
    if any(s != make_statement(bundle, contents, s.commit) for s in about_this):
        raise AdmissionError("the statement on the image contradicts the evidence that it names")
    return about_this[0]


def _read(line: str, digest: str) -> ReleaseStatement:
    """Take a statement out of what cosign prints: an envelope around an in-toto statement."""
    try:
        envelope = json.loads(line, object_pairs_hook=_unique)
        if envelope.keys() != _ENVELOPE_PARTS or envelope["payloadType"] != _IN_TOTO:
            raise ValueError("the envelope has other parts than it should")
        inner = json.loads(
            base64.b64decode(envelope["payload"], validate=True), object_pairs_hook=_unique
        )
        if inner["predicateType"] != STATEMENT_TYPE:
            raise ValueError("it is of another type")
        if digest not in [subject["digest"].get("sha256") for subject in inner["subject"]]:
            raise ValueError("it is about another image")
        return ReleaseStatement.model_validate(inner["predicate"])
    except (ValueError, TypeError, LookupError, AttributeError, RecursionError) as exc:
        raise AdmissionError(f"cannot use a statement on the image: {clean(exc)[:300]}") from exc


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Two programs could each take another one of two parts with the same name."""
    parts = dict(pairs)
    if len(parts) != len(pairs):
        raise ValueError("a name is in there twice")
    return parts
