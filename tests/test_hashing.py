"""What was scanned: the hash must change when the content does, and only then."""

import os
from pathlib import Path

from sentinel.core.hashing import files_digest, hash_target, tree_digest


def test_known_value(tmp_path: Path) -> None:
    """The format is documented, so anyone can recompute it. This pins it."""
    (tmp_path / "a.txt").write_text("hello")
    # printf 'a.txt\0file\0%s\n' $(printf hello | sha256sum | cut -d' ' -f1) | sha256sum
    expected = "cc34cca240cf2e7d31bd25727019303ca5de59e3c6e3e0d89157fe05b32d187a"
    assert tree_digest(tmp_path) == files_digest({"a.txt": b"hello"})
    assert tree_digest(tmp_path) == expected


def test_ignores_time_and_git_but_not_the_executable_bit(tmp_path: Path) -> None:
    script = tmp_path / "run.sh"
    script.write_text("echo")
    before = tree_digest(tmp_path)
    os.utime(script, (0, 0))
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("x")
    assert tree_digest(tmp_path) == before
    script.chmod(0o755)
    assert tree_digest(tmp_path) != before


def test_only_the_top_git_folder_is_left_out(tmp_path: Path) -> None:
    (tmp_path / "sub" / ".git").mkdir(parents=True)
    before = tree_digest(tmp_path)
    (tmp_path / "sub" / ".git" / "payload").write_text("x")
    assert tree_digest(tmp_path) != before


def test_a_pipe_does_not_hang_the_gate(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe")
    assert tree_digest(tmp_path)


def test_images_are_honest_about_what_is_hashed() -> None:
    digest = "ab" * 32
    assert hash_target(f"registry/app@sha256:{digest}") == ("image-digest", digest)
    kind, _ = hash_target("registry/app:latest")
    assert kind == "reference-only"
