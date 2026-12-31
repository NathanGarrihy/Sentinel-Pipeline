"""Checks an evidence bundle: is it intact, does it add up, and who signed it?

`check_bundle` asks three questions, in this order, each only if the one before was answered yes:

    1. unpack           Is the zip exactly the files it claims to hold?
    2. check_contents   Do all hashes match, and do the decisions follow from the evidence
                        and policy inside the bundle when they are worked out again?
    3. check_signature  Did the expected identity sign the manifest?

Without 3 the first two prove little: anyone can build a consistent bundle from scratch.
"""

import io
import json
import re
import stat
import struct
import tempfile
import zipfile
import zlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError

from sentinel import __version__
from sentinel.core.bundler import (
    INVENTORY,
    MANIFEST,
    SIGNATURE,
    SIGNING_STATUS,
    checked_signature,
    database_path,
    pdr_path,
    stderr_path,
)
from sentinel.core.config import ConfigParseError, ScannerConfig
from sentinel.core.executor import ExecutorProtocol, make_result
from sentinel.core.hashing import DIRECTORY, hash_target, sha256_hex
from sentinel.core.inventory import take_inventory
from sentinel.core.orchestrator import has_database, inject_target
from sentinel.core.pdr_factory import build_pdr, evidence_path, overall_verdict
from sentinel.core.policy import SAFE_NAME, Policy
from sentinel.models.inventory import Inventory
from sentinel.models.pdr import PDR_SCHEMA_VERSION, Decision, PolicyDecisionRecord
from sentinel.models.scan_result import ScanResult

MAX_TOTAL_BYTES = 512 * 1024 * 1024

# How far the clock of the machine that scanned may be ahead of this one.
CLOCK_SKEW = timedelta(minutes=5)


class BundleError(Exception):
    """The bundle is not intact, or its contents contradict each other."""


@dataclass(frozen=True, slots=True)
class Contents:
    """What an intact bundle says."""

    verdict: Decision
    policy_sha256: str
    pdrs: tuple[PolicyDecisionRecord, ...]
    inventory: Inventory
    required: frozenset[str]  # scanners that can block


Signature = Literal["verified", "unsigned", "not checked"]


def check_bundle(
    data: bytes,
    executor: ExecutorProtocol,
    signer_options: list[str],
    policy_sha256: str | None = None,
    target: str | None = None,
) -> tuple[Contents, Signature]:
    """Check a bundle, from its bytes to its signature. What its gate said is not judged here.

    Args:
        data:           The zip file, from `load_bundle`.
        executor:       Runs cosign.
        signer_options: See `check_signature`.
        policy_sha256:  If given, the policy that must have judged.
        target:         If given, the local file or folder that must be what was scanned.

    Raises:
        BundleError: At the first thing that does not hold.
        OSError: If the target can't be read.
    """
    files = unpack(data)
    contents = check_contents(files)
    if policy_sha256 and policy_sha256 != contents.policy_sha256:
        raise BundleError("it was judged by another policy than the one you named")
    if target:
        check_target(contents, target)
    return contents, check_signature(files, executor, signer_options)


def read_bundle(path: Path) -> dict[str, bytes]:
    """The files in a bundle on disk. See `unpack`."""
    return unpack(load_bundle(path))


def load_bundle(path: Path) -> bytes:
    """Read the zip file once, so that what is hashed or checked first is what is used later.

    Raises:
        BundleError: If it can't be read, or is too large.
    """
    try:
        if path.stat().st_size > MAX_TOTAL_BYTES:
            raise BundleError("the zip is unreasonably large")
        return path.read_bytes()
    except OSError as exc:
        raise BundleError(f"cannot read the zip: {exc}") from exc


def unpack(data: bytes) -> dict[str, bytes]:
    """Read every file of the zip into memory, refusing anything ambiguous.

    A zip can be built so that two programs see different contents. So: no duplicate names,
    no paths that leave the folder, no links, and no bytes that belong to no listed file.

    Raises:
        BundleError: If the zip is damaged or uses any of those tricks.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            entries = zf.infolist()
            names = [entry.filename for entry in entries]
            if len({name.casefold() for name in names}) != len(names):
                raise BundleError("the zip lists a file name twice")
            for entry in entries:
                _check_entry(entry)
            if sum(entry.file_size for entry in entries) > MAX_TOTAL_BYTES:
                raise BundleError("the zip is unreasonably large")
            _check_layout(data, zf)
            return {entry.filename: zf.read(entry) for entry in entries}
    except (OSError, zipfile.BadZipFile, zlib.error, EOFError, struct.error) as exc:
        raise BundleError(f"cannot read the zip: {exc}") from exc
    except (RuntimeError, NotImplementedError, ValueError) as exc:  # encrypted, odd formats
        raise BundleError(f"unsupported zip: {exc}") from exc


def _check_entry(entry: zipfile.ZipInfo) -> None:
    # orig_filename is the name before Python cuts it at a NUL byte
    name = entry.orig_filename
    if not SAFE_NAME.fullmatch(name) or {".", ".."} & set(name.split("/")):
        raise BundleError(f"unsafe file name in the zip: {name!r}")
    if stat.S_ISLNK(entry.external_attr >> 16):
        raise BundleError(f"{name} is a symbolic link")


def _check_layout(data: bytes, zf: zipfile.ZipFile) -> None:
    """Check the raw bytes: file after file, then the index, then the end record.

    Python reads only the index at the end. Other programs read the header in front of each
    file, so both must say the same, and there must be no bytes that neither mentions. This
    accepts what `sentinel scan` writes; a bundle repacked by another tool may be refused.
    """
    position = 0
    for entry in sorted(zf.infolist(), key=lambda e: e.header_offset):
        name = entry.orig_filename.encode()
        header = struct.pack(
            "<HLLLHH", entry.compress_type, entry.CRC, entry.compress_size, entry.file_size,
            len(name), 0,
        )
        found = data[position : position + 30 + len(name)]
        # The header is: signature, version, flags, method, time and date, then sizes, name
        if entry.header_offset != position or found[8:10] + found[14:] != header + name:
            raise BundleError(f"the zip gives two accounts of {entry.filename}")
        position += len(found) + entry.compress_size

    index_size, index_start, comment_size = struct.unpack("<12xLLH", data[-22:])
    if position != index_start or index_start + index_size + 22 != len(data):
        raise BundleError("the zip has bytes that belong to no listed file")
    if comment_size:
        raise BundleError("the zip has a comment")


def check_contents(files: Mapping[str, bytes]) -> Contents:
    """Recompute every hash and every decision.

    Raises:
        BundleError: At the first thing that does not hold.
    """
    manifest = _manifest(files)
    _check_hashes(files, manifest["files"])

    prefix = "policy/"
    try:
        policy = Policy.from_files(
            {n.removeprefix(prefix): data for n, data in files.items() if n.startswith(prefix)}
        )
    except ConfigParseError as exc:
        raise BundleError(f"the policy in the bundle is not usable: {exc}") from exc

    inventory = _inventory(files)
    expected = {INVENTORY, *(f"{prefix}{name}" for name in policy.files)}
    pdrs = []
    for scanner in policy.config.scanners:
        paths = [pdr_path(scanner.name), evidence_path(scanner.name), stderr_path(scanner.name)]
        if has_database(scanner.name):
            paths.append(database_path(scanner.name))
        for path in paths:
            if path not in files:
                raise BundleError(f"{path} is missing, though the policy runs {scanner.name}")
        expected.update(paths)
        try:
            pdrs.append(_check_pdr(files, policy, inventory, scanner))
        except BundleError as exc:
            written_by = manifest.get("sentinel_version")
            hint = "" if written_by == __version__ else f" (written by Sentinel {written_by!r})"
            raise BundleError(f"{exc}{hint}") from exc
    if unexpected := set(manifest["files"]) - expected:
        raise BundleError(f"no scanner in the policy accounts for {sorted(unexpected)}")
    if len({(pdr.target, pdr.input_hash_kind, pdr.input_hash) for pdr in pdrs}) != 1:
        raise BundleError("the records are not all about the same target")
    if any((pdr.input_hash_kind == DIRECTORY) != (inventory.kind == "folder") for pdr in pdrs):
        raise BundleError(f"{INVENTORY} and the records disagree on what kind of target it was")

    contents = Contents(
        verdict=overall_verdict(policy, pdrs),
        policy_sha256=policy.sha256,
        pdrs=tuple(pdrs),
        inventory=inventory,
        required=frozenset(s.name for s in policy.config.scanners if s.required),
    )
    for key, actual in (
        ("verdict", contents.verdict),
        ("policy_sha256", policy.sha256),
        ("policy_version", policy.config.policy_version),
    ):
        if manifest.get(key) != actual:
            raise BundleError(
                f"the manifest says {key} is {manifest.get(key)!r}, but it works out as {actual!s}"
            )
    return contents


def _manifest(files: Mapping[str, bytes]) -> dict[str, Any]:
    if MANIFEST not in files:
        raise BundleError(f"{MANIFEST} is missing")
    try:
        manifest = json.loads(files[MANIFEST])
    except (ValueError, RecursionError) as exc:
        raise BundleError(f"{MANIFEST} is not valid JSON") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise BundleError(f"{MANIFEST} does not list the files")
    if manifest.get("schema_version") != PDR_SCHEMA_VERSION:
        raise BundleError(
            f"it has format {manifest.get('schema_version')!r} and this Sentinel checks format "
            f"{PDR_SCHEMA_VERSION!r}. Use the Sentinel version that wrote it"
        )
    return manifest


def _inventory(files: Mapping[str, bytes]) -> Inventory:
    if INVENTORY not in files:
        raise BundleError(f"{INVENTORY} is missing")
    try:
        return Inventory.model_validate_json(files[INVENTORY])
    except ValidationError as exc:
        raise BundleError(f"{INVENTORY} is not valid: {exc.errors()[0]['msg']}") from exc


def _check_hashes(files: Mapping[str, bytes], listed: Mapping[str, object]) -> None:
    present = set(files) - {MANIFEST, SIGNATURE, SIGNING_STATUS}
    if extra := present - set(listed):
        raise BundleError(f"not in the manifest: {sorted(extra)}")
    if missing := set(listed) - present:
        raise BundleError(f"listed in the manifest but missing: {sorted(missing)}")
    for name in sorted(present):
        if sha256_hex(files[name]) != listed[name]:
            raise BundleError(f"{name} was changed: its hash is not the one in the manifest")


def _check_pdr(
    files: Mapping[str, bytes], policy: Policy, inventory: Inventory, scanner: ScannerConfig
) -> PolicyDecisionRecord:
    """Rebuild the record from the raw evidence and the policy; it must come out identical.

    Four things cannot be rebuilt and are taken from the record: the exit code, the target,
    its hash, and the time.
    """
    name = pdr_path(scanner.name)
    try:
        stated = PolicyDecisionRecord.model_validate_json(files[name])
    except ValidationError as exc:
        raise BundleError(f"{name} is not a valid record: {exc.errors()[0]['msg']}") from exc

    scan_result = ScanResult(
        scanner_name=scanner.name,
        scanner_type=scanner.type,
        command=tuple(inject_target(scanner.command, stated.target)),
        target=stated.target,
        result=make_result(
            files[evidence_path(scanner.name)], files[stderr_path(scanner.name)], stated.exit_code
        ),
        database=files.get(database_path(scanner.name)),
    )
    target_hash = (stated.input_hash_kind, stated.input_hash)
    rebuilt = build_pdr(scan_result, policy, target_hash, inventory, now=stated.timestamp)
    for field in PolicyDecisionRecord.model_fields:
        if getattr(stated, field) != getattr(rebuilt, field):
            raise BundleError(
                f"{name} does not follow from the evidence: '{field}' should be "
                f"{getattr(rebuilt, field)!r}"
            )
    return stated


def check_target(contents: Contents, target: str) -> None:
    """Check that a local file or folder is the one that was scanned.

    Raises:
        BundleError: If its hash differs, or the inventory in the bundle is not its inventory.
    """
    kind, digest = hash_target(target)
    if any((pdr.input_hash_kind, pdr.input_hash) != (kind, digest) for pdr in contents.pdrs):
        raise BundleError(f"{target} is not what was scanned: its hash is {digest} ({kind})")
    if take_inventory(target) != contents.inventory:
        raise BundleError(f"{INVENTORY} does not describe {target}")


def expired_since(contents: Contents, today: date) -> list[str]:
    """Risks that a decision rests on and that were accepted only until a day now past."""
    return [
        f"{a.finding}, accepted by {a.accepted_by} until {a.expires}"
        for pdr in contents.pdrs
        if pdr.scanner in contents.required
        for a in pdr.accepted
        if a.expires and a.expires < today
    ]


def why_stale(contents: Contents, max_age_days: int, now: datetime) -> str | None:
    """Why a bundle that was right when it was made should not open a gate now, or None.

    The time is the one its signer wrote down, so this only means something once the
    signature was checked.
    """
    oldest = min(pdr.timestamp for pdr in contents.pdrs)
    if max(pdr.timestamp for pdr in contents.pdrs) > now + CLOCK_SKEW:
        return "it is dated in the future"
    if now - oldest > timedelta(days=max_age_days):
        day = oldest.astimezone(UTC).date()
        return f"it was decided {(now - oldest).days} days ago, on {day}"
    if expired := expired_since(contents, now.astimezone(UTC).date()):
        return f"it rests on an acceptance that has expired: {'; '.join(expired)}"
    return None


def check_signature(
    files: Mapping[str, bytes], executor: ExecutorProtocol, signer_options: list[str]
) -> Signature:
    """Check the signature over the manifest with `cosign verify-blob`.

    Args:
        files:          Content of the bundle, from read_bundle().
        executor:       Runs cosign.
        signer_options: The cosign options that say who must have signed. Empty means nobody
                        said, and then the signature proves nothing and is not checked.

    Raises:
        BundleError: If the signature is wrong, or was removed.
    """
    if SIGNATURE not in files:
        if b'"signed"' in files.get(SIGNING_STATUS, b""):
            raise BundleError("the bundle says it was signed, but the signature is gone")
        return "unsigned"
    try:
        signature = checked_signature(files[SIGNATURE])
    except ValueError as exc:
        raise BundleError(str(exc)) from exc
    if not signer_options:
        return "not checked"
    with tempfile.TemporaryDirectory() as folder:
        for name, data in ((MANIFEST, files[MANIFEST]), (SIGNATURE, signature)):
            (Path(folder) / name).write_bytes(data)
        result = executor.execute(
            ["cosign", "verify-blob", *signer_options]
            + ["--bundle", str(Path(folder) / SIGNATURE), str(Path(folder) / MANIFEST)]
        )
    if result.exit_code != 0:
        raise BundleError(f"the signature does not hold: {cause(result.stderr)}")
    return "verified"


def cause(said: str) -> str:
    """Why cosign failed, without the warnings before it and without saying it twice."""
    again = r"^(?:main\.go:\d+: )?error during command execution"
    error = re.search(rf"^Error: (.*?)(?={again}|\Z)", said, re.MULTILINE | re.DOTALL)
    return _ending(error[1] if error else said)


def _ending(text: str, limit: int = 400) -> str:
    """The last lines of a tool's message, where the cause is. Never starts inside a line
    without saying so."""
    text = text.strip()
    if len(text) <= limit:
        return text
    _, newline, whole_lines = text[-limit:].partition("\n")
    return whole_lines if newline else f"...{text[-limit:]}"
