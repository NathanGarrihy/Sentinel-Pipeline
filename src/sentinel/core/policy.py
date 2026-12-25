"""Loads the policy: sentinel.yaml plus every file it refers to.

The files are read once, into memory. That one copy is hashed (`policy_sha256`), laid out for
the scanners to run against, used to judge the findings, and put in the evidence bundle. So
the rules that ran, the rules that were hashed and the rules an auditor sees are the same bytes.
"""

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from sentinel.core.config import (
    ConfigNotFoundError,
    ConfigParseError,
    SentinelConfig,
    parse_config,
)
from sentinel.core.hashing import files_digest

CONFIG_NAME = "sentinel.yaml"

# Plain names only, so that a bundle means the same thing to every unzip program.
SAFE_NAME = re.compile(r"[A-Za-z0-9_.@+ -]+(/[A-Za-z0-9_.@+ -]+)*")

_RULE_SUFFIXES = {".yml", ".yaml", ".json", ".toml"}


@dataclass(frozen=True, slots=True)
class Policy:
    """A validated config and the exact files it came from (relative path → content)."""

    config: SentinelConfig
    files: Mapping[str, bytes]
    sha256: str

    @classmethod
    def from_files(cls, files: Mapping[str, bytes]) -> "Policy":
        """Build a policy from file contents, e.g. those found in an evidence bundle.

        Raises:
            ConfigParseError: If sentinel.yaml is absent or invalid.
        """
        if CONFIG_NAME not in files:
            raise ConfigParseError(f"{CONFIG_NAME} is missing")
        return cls(parse_config(files[CONFIG_NAME]), files, files_digest(files))

    def write_to(self, folder: Path) -> None:
        """Lay the policy files out in an empty folder."""
        for name, data in self.files.items():
            path = folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)


def load_policy(config_path: Path) -> Policy:
    """Read sentinel.yaml and the files it names: scanner rules, VEX documents, VEX evidence.

    Raises:
        ConfigNotFoundError: If the config file does not exist.
        ConfigParseError: If it is invalid, or names a file outside its own folder.
    """
    if not config_path.is_file():
        raise ConfigNotFoundError(f"Config file not found: {config_path.resolve()}")

    root = config_path.parent
    config_bytes = config_path.read_bytes()
    config = parse_config(config_bytes)
    files: dict[str, bytes] = {}

    for scanner in config.scanners:
        for argument in scanner.command[1:]:
            _add_named_files(files, root, argument)

    for name in config.policy.vex.files:
        if not (root / name).is_file():
            raise ConfigParseError(f"VEX file not found: {name}")
        _add(files, root, name)
        evidence = evidence_name(name)
        if (root / evidence).is_file():
            _add(files, root, evidence)

    files[CONFIG_NAME] = config_bytes
    return Policy.from_files(files)


def evidence_name(vex_name: str) -> str:
    """`a/b.vex.json` → `a/b.evidence.json`, the file ProveIt writes beside its VEX document."""
    return vex_name.removesuffix(".json").removesuffix(".vex") + ".evidence.json"


def _add_named_files(files: dict[str, bytes], root: Path, argument: str) -> None:
    """If a command argument (`rules.yml`, `--config=rules.yml`) names a policy file, add it."""
    for name in {argument, argument.partition("=")[2]}:
        if not name or name.startswith("-") or "{target}" in name or Path(name) == Path():
            continue
        if os.path.isfile(root / name):
            _add(files, root, name)
        elif os.path.isdir(root / name):
            _check_inside(root, name)
            for child in sorted(p for p in (root / name).rglob("*") if p.is_file()):
                _add(files, root, child.relative_to(root).as_posix())
        elif Path(name).suffix in _RULE_SUFFIXES:
            # Trivy, for one, carries on without a word if its --secret-config is missing.
            raise ConfigParseError(f"{name}: named by a scanner command but not found")


def _add(files: dict[str, bytes], root: Path, name: str) -> None:
    _check_inside(root, name)
    files[Path(name).as_posix()] = (root / name).read_bytes()


def _check_inside(root: Path, name: str) -> None:
    """A file elsewhere would be used without being hashed, or would leak into the bundle."""
    outside = Path(name).is_absolute() or ".." in Path(name).parts
    if outside or not (root / name).resolve().is_relative_to(root.resolve()):
        raise ConfigParseError(
            f"{name}: policy files must be inside the folder that holds {CONFIG_NAME}"
        )
    if not SAFE_NAME.fullmatch(Path(name).as_posix()):
        raise ConfigParseError(f"{name}: policy file names must be plain ASCII")
