"""Evidence bundle builder for Sentinel.

Takes the outputs of the scanner orchestrator and PDR factory and assembles
the evidence.zip bundle defined in Rule C.

Bundle layout:
    /
    ├── manifest.json                 # Root of Trust: SHA-256 of every file below, and the verdict
    ├── signature.cosign-bundle.json  # Signature over manifest.json (only when signed)
    ├── signing_status.json           # "signed" | "failed" | "skipped" + reason (information only)
    ├── pdr/                          # Policy Decision Records
    │   └── pdr-{name}.json
    ├── raw/                          # What each scanner printed, byte for byte
    │   ├── inventory.json            # What there was to check, listed by Sentinel itself
    │   ├── {name}-output.json
    │   ├── {name}-database.json      # How old its vulnerability data was, by its own account
    │   └── {name}-stderr.txt
    └── policy/                       # What judged: sentinel.yaml, rules, VEX, evidence

Design decisions:
    - The manifest covers every file except itself and the two signing files. Signing the
      manifest therefore signs everything. The signing files are written after the manifest,
      so they cannot be in it; `sentinel verify` never takes signing_status.json's word.
    - signature.cosign-bundle.json is cosign's own bundle format: the signature and, when
      keyless, the Fulcio certificate and the Rekor log entry. A bare signature could not be
      checked later: keyless keys are thrown away. Only the format of cosign 3 is written and
      read, see `checked_signature`.
    - Signing is keyless (OIDC via cosign) unless a key is given. --skip-signing bypasses it.
    - Signing failure does NOT abort bundle creation — outcome is recorded in
      signing_status.json and the caller receives a non-"signed" BundleResult.
    - The zip is written to a new temporary file beside output_path, then moved into place.
"""

import json
import os
import tempfile
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from sentinel import __version__
from sentinel.core.executor import ExecutorProtocol
from sentinel.core.hashing import sha256_hex
from sentinel.core.pdr_factory import evidence_path, overall_verdict
from sentinel.core.policy import Policy
from sentinel.models.inventory import Inventory
from sentinel.models.pdr import PDR_SCHEMA_VERSION, PolicyDecisionRecord
from sentinel.models.scan_result import ScanResult

MANIFEST = "manifest.json"
INVENTORY = "raw/inventory.json"
SIGNATURE = "signature.cosign-bundle.json"
SIGNING_STATUS = "signing_status.json"

_SIGNATURE_PARTS = {"mediaType", "verificationMaterial", "messageSignature"}

# Tells cosign to use none of the public services
_OFFLINE = b'{"mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json"}'

SigningStatus = Literal["signed", "failed", "skipped"]


@dataclass(frozen=True, slots=True)
class BundleResult:
    """Result of a build_bundle() call.

    Attributes:
        path:           Path to the written evidence.zip.
        signing_status: "signed"  — cosign succeeded; its bundle file is in the zip.
                        "failed"  — cosign ran but did not produce a signature.
                        "skipped" — --skip-signing was passed; cosign was not invoked.
        signing_error:  Human-readable reason for failure. None when signed or skipped.
    """

    path: Path
    signing_status: SigningStatus
    signing_error: str | None = None


def pdr_path(scanner_name: str) -> str:
    return f"pdr/pdr-{scanner_name}.json"


def stderr_path(scanner_name: str) -> str:
    return f"raw/{scanner_name}-stderr.txt"


def database_path(scanner_name: str) -> str:
    return f"raw/{scanner_name}-database.json"


def checked_signature(data: bytes) -> bytes:
    """The same signature, if it is in the format of cosign 3 and holds nothing else.

    The format of cosign 2 can hold a public key. Up to versions 2.6.4 and 3.1.2, cosign checks
    the signature with that key, whichever key or signer it was told to expect
    (GHSA-fx35-mq7g-6g98), so anybody's signature would do. It finds the key even in a file that
    looks like the new format, and under a name in any case. So exactly the parts of the new
    format are allowed, and cosign gets them as they were read here.

    Raises:
        ValueError: If it is in another format.
    """
    try:
        parts = json.loads(data)
    except (ValueError, RecursionError):
        parts = None
    if not isinstance(parts, dict) or parts.keys() != _SIGNATURE_PARTS:
        msg = (
            "the signature is not in the format of cosign 3. In the old format, some versions of "
            "cosign accept a forged one"
        )
        raise ValueError(msg)
    return json.dumps(parts).encode()


def build_bundle(
    scan_results: list[ScanResult],
    pdrs: list[PolicyDecisionRecord],
    policy: Policy,
    inventory: Inventory,
    executor: ExecutorProtocol,
    output_path: Path,
    skip_signing: bool = False,
    signing_key: Path | None = None,
) -> BundleResult:
    """Assemble an evidence bundle from scanner results and PDRs.

    Args:
        scan_results: One ScanResult per scanner, in config order.
        pdrs:         One PDR per scan result, in the same order.
        policy:       The policy that judged them; its files go into the bundle.
        inventory:    What there was to check, as the PDRs were judged with.
        executor:     ExecutorProtocol used to invoke cosign (Rule A — no raw subprocess).
        output_path:  Destination path for the evidence.zip file.
        skip_signing: If True, skip cosign entirely (signing_status = "skipped").
        signing_key:  Cosign private key. None means keyless.

    Returns:
        BundleResult describing the output path and signing outcome.
    """
    files = {f"policy/{name}": data for name, data in policy.files.items()}
    files[INVENTORY] = inventory.model_dump_json(indent=2).encode()
    for scan_result, pdr in zip(scan_results, pdrs, strict=True):
        name = scan_result.scanner_name
        files[evidence_path(name)] = scan_result.result.stdout_bytes
        files[stderr_path(name)] = scan_result.result.stderr_bytes
        if scan_result.database is not None:
            files[database_path(name)] = scan_result.database
        files[pdr_path(name)] = pdr.model_dump_json(indent=2).encode()

    manifest = {
        "schema_version": PDR_SCHEMA_VERSION,
        "sentinel_version": __version__,
        "policy_version": policy.config.policy_version,
        "policy_sha256": policy.sha256,
        "verdict": overall_verdict(policy, pdrs),
        "timestamp": datetime.now(UTC).isoformat(),
        "files": {name: sha256_hex(data) for name, data in sorted(files.items())},
    }
    files[MANIFEST] = json.dumps(manifest, indent=2).encode()

    status: SigningStatus = "skipped"
    error: str | None = None
    if not skip_signing:
        tool = policy.config.signing.tool
        signature, error = _sign(files[MANIFEST], tool, signing_key, executor)
        status = "signed" if signature else "failed"
        if signature:
            files[SIGNATURE] = signature
    files[SIGNING_STATUS] = json.dumps({"status": status, "reason": error}, indent=2).encode()

    _write_zip(files, output_path)
    return BundleResult(path=output_path, signing_status=status, signing_error=error)


def _sign(
    manifest: bytes, tool: str, key: Path | None, executor: ExecutorProtocol
) -> tuple[bytes, str | None]:
    """Sign the manifest. Returns (cosign bundle, None), or (b"", why it failed)."""
    with tempfile.TemporaryDirectory() as folder:
        manifest_file = Path(folder) / MANIFEST
        signature_file = Path(folder) / SIGNATURE
        manifest_file.write_bytes(manifest)
        key_options = []
        if key:
            # A key can be checked without the public Rekor log, so nothing is uploaded to it.
            config_file = Path(folder) / "signing-config.json"
            config_file.write_bytes(_OFFLINE)
            key_options = ["--key", str(key.resolve()), "--signing-config", str(config_file)]
        result = executor.execute(
            [tool, "sign-blob", "--yes", *key_options]
            + ["--bundle", str(signature_file), str(manifest_file)]
        )
        if result.exit_code != 0:
            return b"", result.stderr.strip() or f"{tool} exited {result.exit_code}"
        if not signature_file.is_file() or not signature_file.read_bytes():
            return b"", f"{tool} exited 0 but wrote no signature"
        try:
            return checked_signature(signature_file.read_bytes()), None
        except ValueError as exc:
            return b"", str(exc)


def _write_zip(files: dict[str, bytes], output_path: Path) -> None:
    """Write to a new file with an unpredictable name, then move it into place."""
    handle, tmp_name = tempfile.mkstemp(dir=output_path.parent, prefix=".sentinel-")
    try:
        with os.fdopen(handle, "wb") as stream, zipfile.ZipFile(
            stream, "w", zipfile.ZIP_DEFLATED
        ) as zf:
            for name, data in sorted(files.items()):
                zf.writestr(name, data)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, output_path)
    except BaseException:
        os.unlink(tmp_name)
        raise
