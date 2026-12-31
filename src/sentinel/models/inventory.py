from typing import Literal

from pydantic import BaseModel, ConfigDict


class DependencyFile(BaseModel):
    """A file in the target that declares dependencies.

    Attributes:
        path: Relative to the target, with "/" between folders.
        pinned: False if a scanner that lists this file may still have skipped part of it
            without saying so, or doesn't open files of its kind at all.
        names: The packages it declares, where Sentinel can read them. One that the lock file
            doesn't have was not looked up. Development-only ones are left out.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str
    pinned: bool
    names: tuple[str, ...] = ()


class Inventory(BaseModel):
    """What there was to check, so that what a scanner left out can be told from its report.

    Attributes:
        kind: "folder", or "other" for an image or a single file, which are not looked into.
        dependency_files: Every file that declares dependencies.
        source_files: Number of source files per extension (".py").
        skipped: Folders that were not looked into.
        out_of_reach: Folders holding files that the dependency and secret scanner never opens.
        marked: Python files that start with a byte order mark, which can hide code from semgrep.
        utf_16: Files with text in UTF-16, in which trivy finds no secrets.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["folder", "other"]
    dependency_files: tuple[DependencyFile, ...]
    source_files: dict[str, int]
    skipped: tuple[str, ...]
    out_of_reach: tuple[str, ...]
    marked: tuple[str, ...]
    utf_16: tuple[str, ...]
