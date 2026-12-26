from typing import Literal

from pydantic import BaseModel, ConfigDict


class DependencyFile(BaseModel):
    """A file in the target that declares dependencies.

    Attributes:
        path: Relative to the target, with "/" between folders.
        pinned: False if a scanner that lists this file may still have skipped part of it
            without saying so. Only ever False for pip requirement files.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str
    pinned: bool


class Inventory(BaseModel):
    """What there was to check, so that what a scanner left out can be told from its report.

    Attributes:
        kind: "folder", or "other" for an image or a single file, which are not looked into.
        dependency_files: Every file that declares dependencies.
        source_files: Number of source files per extension (".py").
        skipped: Folders that were not looked into.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["folder", "other"]
    dependency_files: tuple[DependencyFile, ...]
    source_files: dict[str, int]
    skipped: tuple[str, ...]
