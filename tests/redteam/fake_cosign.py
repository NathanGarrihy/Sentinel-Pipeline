"""A stand-in for cosign. Who signed what is really checked, but a signature is only a hash.

The signer is the text in the key file, or KEYLESS. The images and what is attached to them are in
a file beside the script. Two flaws of older versions are in here, seen with the real 3.1.2, so
that the tests show what Sentinel does about them.
"""

import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

KEYLESS = "the workflow"
REGISTRY = "registry.json"  # digest → {"signers": [...], "envelopes": [...]}


def sign(signer: str, data: bytes) -> str:
    return hashlib.sha256(signer.encode() + b"\0" + data).hexdigest()


def envelope(signer: str, statement: bytes) -> dict[str, Any]:
    return {
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(statement).decode(),
        "signatures": [{"sig": sign(signer, statement)}],
    }


def _as_go_reads(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """The case of a name doesn't matter, and of two that are the same, the last one counts."""
    return {name.lower(): value for name, value in pairs}


def main(args: list[str]) -> int | str:
    """The exit code, or an error message, for sys.exit()."""

    def option(name: str) -> str:
        return args[args.index(name) + 1]

    if args[0] == "version":
        return 0
    signer = Path(option("--key")).read_text() if "--key" in args else KEYLESS
    if args[0] in ("sign-blob", "verify-blob"):
        return _blob(args[0], signer, Path(option("--bundle")), Path(args[-1]).read_bytes())

    digest = args[-1].partition("@sha256:")[2]
    registry = Path(__file__).with_name(REGISTRY)
    image = json.loads(registry.read_text()).get(digest, {}) if registry.exists() else {}
    if args[0] == "verify":
        return 0 if signer in image.get("signers", ()) else "Error: no signatures found"
    if args[0] == "verify-attestation":
        found = [
            raw
            for raw in image.get("envelopes", ())
            if _is_genuine(raw, signer, digest, option("--type"))
        ]
        print("\n".join(found))
        return 0 if found else "Error: no matching attestations"
    return f"Error: unknown command {args[0]}"


def _blob(command: str, signer: str, bundle: Path, data: bytes) -> int | str:
    good = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {},
        "messageSignature": {"signature": sign(signer, data)},
    }
    if command == "sign-blob":
        bundle.write_text(json.dumps(good))
        return 0
    # GHSA-fx35-mq7g-6g98, up to 2.6.4 and 3.1.2: a key that comes with the signature is believed.
    old = json.loads(bundle.read_text(), object_pairs_hook=_as_go_reads)
    if "cert" in old and old.get("base64signature") == sign(old["cert"], data):
        return 0
    return 0 if json.loads(bundle.read_text()) == good else "Error: invalid signature"


def _is_genuine(raw: str, signer: str, digest: str, kind: str) -> bool:
    """GHSA-m887-h3mp-ww97, up to 3.1.5: one payload is checked, and all of them are printed."""
    parts = json.loads(raw, object_pairs_hook=_as_go_reads)
    payload = base64.b64decode(parts["payload"])
    statement = json.loads(payload)
    return (
        parts["signatures"][0]["sig"] == sign(signer, payload)
        and statement["predicateType"] == kind
        and any(subject["digest"]["sha256"] == digest for subject in statement["subject"])
    )


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
