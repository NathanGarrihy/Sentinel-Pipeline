"""Hashes of what was scanned and of the policy that judged it."""

import hashlib
import os
import re
from collections.abc import Mapping
from pathlib import Path

DIRECTORY = "directory-tree-sha256"
FILE = "file-sha256"
IMAGE_DIGEST = "image-digest"
REFERENCE_ONLY = "reference-only"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest_entries(entries: list[tuple[bytes, bytes, str]]) -> str:
    """SHA-256 over sorted `path NUL kind NUL content-hash LF` records.

    A path cannot contain NUL and the last two parts have a fixed form, so two different
    trees cannot produce the same stream of records.
    """
    digest = hashlib.sha256()
    for path, kind, content_hash in sorted(entries):
        digest.update(path + b"\0" + kind + b"\0" + content_hash.encode() + b"\n")
    return digest.hexdigest()


def files_digest(files: Mapping[str, bytes]) -> str:
    """Digest of files held in memory (the policy). Same format as `tree_digest`."""
    return _digest_entries(
        [(name.encode(), b"file", sha256_hex(data)) for name, data in files.items()]
    )


def tree_digest(root: Path) -> str:
    """Digest of a directory: every path, whether it is executable, and its content.

    Left out: the top-level `.git` directory (it changes without the code changing), empty
    directories (git does not record them), timestamps and owners. A symlink is recorded
    as the text it points to and never followed.
    """
    entries: list[tuple[bytes, bytes, str]] = []
    for folder, subfolders, names in os.walk(root, onerror=_raise):
        here = Path(folder)
        if here == root and ".git" in subfolders and not (root / ".git").is_symlink():
            subfolders.remove(".git")
        links = [name for name in subfolders if (here / name).is_symlink()]
        for name in names + links:
            path = here / name
            kind, content_hash = _hash_entry(path)
            entries.append((os.fsencode(path.relative_to(root).as_posix()), kind, content_hash))
    return _digest_entries(entries)


def _raise(error: OSError) -> None:
    raise error


def _hash_entry(path: Path) -> tuple[bytes, str]:
    if path.is_symlink():
        return b"link", sha256_hex(os.fsencode(os.readlink(path)))
    if not path.is_file():
        return b"special", sha256_hex(b"")  # a socket or pipe: reading it could hang
    kind = b"executable" if path.stat().st_mode & 0o100 else b"file"
    return kind, _file_digest(path)


def _file_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def hash_target(target: str) -> tuple[str, str]:
    """Identify what is about to be scanned.

    Returns:
        (kind, hash). For an image given by digest, the digest. For an image given by tag
        there is no content to hash here, so the kind is "reference-only" and the hash is
        that of the name.
    """
    path = Path(target)
    if path.is_dir():
        return DIRECTORY, tree_digest(path)
    if path.is_file():
        return FILE, _file_digest(path)
    digest = re.fullmatch(r"[^@\s]+@sha256:([0-9a-f]{64})", target)
    if digest:
        return IMAGE_DIGEST, digest.group(1)
    return REFERENCE_ONLY, sha256_hex(target.encode())
