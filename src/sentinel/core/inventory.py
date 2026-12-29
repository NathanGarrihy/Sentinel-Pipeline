"""What is there to check, and what did no scanner check?

A scanner that finds no file it understands reports success. So Sentinel takes its own
inventory of the target, before the scan, and compares it with what the scanners say they read.

The files come from the code being judged. They are only parsed as data, and one that can't be
parsed counts as declaring dependencies: at worst that blocks a release that was fine.

Not counted: dependencies that are only for development (npm "devDependencies", Python
"dependency-groups", Composer "require-dev", Dart "dev_dependencies"). Trivy leaves most of
those out by design.
"""

import json
import os
import re
import tomllib
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from sentinel.core.parsers.base import clean
from sentinel.models.inventory import DependencyFile, Inventory

# Installed copies of dependencies, not declarations of them.
_SKIPPED_FOLDERS = {"node_modules", ".venv"}
# Trivy leaves these out at the top of any folder it scans, because it takes the folder for a
# whole file system. It doesn't say so, and no option changes it.
_OUT_OF_REACH = {"dev", "proc", "sys"}
_INSTALLED_BY_COMPOSER = "vendor/composer/installed.json"

_SOURCE_SUFFIXES = {
    ".bash", ".c", ".cc", ".cjs", ".clj", ".cpp", ".cs", ".dart", ".ex", ".exs", ".go", ".h",
    ".hpp", ".java", ".js", ".jsx", ".kt", ".kts", ".lua", ".m", ".mjs", ".php", ".pl", ".ps1",
    ".py", ".r", ".rb", ".rs", ".scala", ".sh", ".sol", ".sql", ".swift", ".ts", ".tsx", ".vb",
    ".vue",
}


def take_inventory(target: str) -> Inventory:
    """List what the target declares. Links are not followed, as in `tree_digest`."""
    root = Path(target)
    if not root.is_dir():
        return Inventory(
            kind="other", dependency_files=(), source_files={}, skipped=(), out_of_reach=()
        )
    declared: list[DependencyFile] = []
    sources: Counter[str] = Counter()
    skipped: list[str] = []
    out_of_reach: set[str] = set()
    dotnet_shared: list[Path] = []
    for folder, subfolders, names in os.walk(root, onerror=_raise):
        here = Path(folder)
        if here == root and ".git" in subfolders:
            subfolders.remove(".git")
        installed = set(_SKIPPED_FOLDERS)
        if (here / _INSTALLED_BY_COMPOSER).is_file():
            installed.add("vendor")
        if any(_adds_to_projects(here / name) for name in names):
            dotnet_shared.append(here)
        for name in installed.intersection(subfolders):
            subfolders.remove(name)
            skipped.append(_relative(here / name, root))
        if names and here != root:
            out_of_reach |= _OUT_OF_REACH.intersection(here.relative_to(root).parts[:1])
        for name in names:
            path = here / name
            suffix = path.suffix.lower()
            if suffix in _SOURCE_SUFFIXES and not path.is_symlink():
                sources[suffix] += 1
            check = _declaration_check(path)
            if check is None:
                continue
            declares, pinned = _examine(path, check)
            if path.suffix.lower() in _DOTNET_PROJECTS:
                declares = declares or any(here.is_relative_to(above) for above in dotnet_shared)
            if declares:
                declared.append(DependencyFile(path=_relative(path, root), pinned=pinned))
    return Inventory(
        kind="folder",
        dependency_files=tuple(sorted(declared, key=lambda file: file.path)),
        source_files=dict(sorted(sources.items())),
        skipped=tuple(sorted(skipped)),
        out_of_reach=tuple(sorted(out_of_reach)),
    )


def _raise(error: OSError) -> None:
    raise error


def _relative(path: Path, root: Path) -> str:
    """In the form that scanner reports are compared in (see `clean`)."""
    return clean(path.relative_to(root).as_posix())


# ---- Does this file declare dependencies? ------------------------------------------------------

# Returns (declares any, all of it is pinned).
_Check = Callable[[str], tuple[bool, bool]]


def _examine(path: Path, check: _Check) -> tuple[bool, bool]:
    if path.is_symlink() or not path.is_file():
        return True, False  # scanners don't follow it either
    try:
        text = path.read_text(encoding="utf-8-sig")
        if "\0" in text:
            return True, False  # another encoding, such as UTF-16, or not text at all
        return check(text)
    except (ValueError, TypeError, AttributeError, RecursionError):
        return True, False


def _declaration_check(path: Path) -> _Check | None:
    if path.suffix.lower() in _PACKAGES:
        return None if path.as_posix().endswith(_BUILD_TOOLS) else _never_opened
    if _is_requirements(path.name, path.parent.name):
        return _requirements
    return _CHECKS.get(_kind_of(path.name))


def _kind_of(name: str) -> str:
    """The key of a file name in _CHECKS and _LOCKS: some kinds are told by the suffix alone.

    NuGet does not mind the case of a name, but trivy does, and leaves out "Packages.config".
    """
    suffix = Path(name).suffix.lower()
    if suffix in _DOTNET_PROJECTS:
        return ".csproj"
    if suffix == ".gemspec":
        return suffix
    return "packages.config" if name.lower() == "packages.config" else name


_DOTNET_PROJECTS = {".csproj", ".fsproj", ".vbproj"}


def _adds_to_projects(path: Path) -> bool:
    """True for a file that gives packages to every .NET project in its folder and below."""
    name = path.name.lower()
    if name in ("directory.build.props", "directory.build.targets"):
        return _examine(path, _mentions(r"<PackageReference\b"))[0]
    return name == "directory.packages.props" and _examine(
        path, _mentions(r"<GlobalPackageReference\b")
    )[0]


def _is_requirements(name: str, folder: str) -> bool:
    """requirements.txt, requirements-dev.txt, requirements/base.txt, and .in for pip-tools"""
    in_name = name.startswith("requirements") or folder == "requirements"
    return in_name and name.endswith((".txt", ".in"))


# The only form trivy reads in full: one exact version, maybe with a marker and hashes.
# "*+" and "++" never give back what they matched. With plain "*" and "+", one very long line made
# to almost match would keep the gate busy for hours.
_PINNED = re.compile(
    r"[\w.-]++\s*+(\[[^\]]*+\]\s*+)?==\s*+[^\s*,;=]++(\s*+;[^#]*+|(\s++--hash[= ]\S++)*+)",
    re.ASCII,
)


def _requirements(text: str) -> tuple[bool, bool]:
    lines = [
        re.sub(r"(^|\s)#.*", "", line).strip()
        for line in re.sub(r"\\\r?\n", " ", text).splitlines()
    ]
    declared = [line for line in lines if line and not _is_harmless_option(line)]
    return bool(declared), all(_PINNED.fullmatch(line) for line in declared)


def _is_harmless_option(line: str) -> bool:
    """True for options that add no dependency. `-r x.txt` does: trivy doesn't open x.txt.

    Another requirements.txt is fine, because trivy and the inventory both find it by name.
    """
    if not line.startswith("-"):
        return False
    include = re.fullmatch(r"(?:-r|--requirement)[\s=]*+(\S+)", line)
    if include:
        return re.split(r"[/\\]", include[1])[-1] == "requirements.txt"
    if line in ("-e .", "--editable ."):
        return True  # the project itself
    return not re.match(r"-r|--requirement|-e|--editable", line)


def _toml(declares: Callable[[dict[str, Any]], object]) -> _Check:
    return lambda text: (bool(declares(tomllib.loads(text))), True)


def _pyproject(data: dict[str, Any]) -> bool:
    project = data.get("project", {})
    dynamic = {"dependencies", "optional-dependencies"}.intersection(project.get("dynamic", ()))
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    return bool(
        project.get("dependencies")
        or any(project.get("optional-dependencies", {}).values())
        or dynamic
        or set(poetry) - {"python"}
    )


def _cargo(data: dict[str, Any]) -> bool:
    tables = [data, *data.get("target", {}).values()]
    keys = ("dependencies", "build-dependencies")
    return any(table.get(key) for table in tables for key in keys)


def _package_json(text: str) -> tuple[bool, bool]:
    data = json.loads(text)
    keys = ("dependencies", "optionalDependencies", "peerDependencies")
    return any(data.get(key) for key in keys), True


def _composer(text: str) -> tuple[bool, bool]:
    """Packages are "vendor/name". "php" and "ext-json" are what the machine must provide."""
    return any("/" in name for name in json.loads(text).get("require", ())), True


def _mentions(pattern: str) -> _Check:
    """For formats that are programs, or too loose to parse."""
    return lambda text: (re.search(pattern, text, re.MULTILINE) is not None, True)


def _conda(text: str) -> tuple[bool, bool]:
    """Trivy lists these packages but has no vulnerability data for them, so never "read"."""
    return re.search(_YAML_DEPENDENCIES, text, re.MULTILINE) is not None, False


# Finished packages. `trivy fs` doesn't open them: it expects a lock file to name them.
_PACKAGES = {".jar", ".war", ".ear", ".aar", ".whl", ".egg", ".nupkg", ".gem"}
# Nearly every Gradle or Maven project commits one of these. They start the build tool.
_BUILD_TOOLS = ("/gradle/wrapper/gradle-wrapper.jar", "/.mvn/wrapper/maven-wrapper.jar")


def _never_opened(text: str) -> tuple[bool, bool]:
    return True, False


def _always(text: str) -> tuple[bool, bool]:
    """Trivy lists these even when they declare nothing, so there is no need to look."""
    return True, True


# Looser than the usual form, because these files are programs. "[^#\n]*" leaves comments out.
_GEMFILE = r"^[^#\n]*\b(gem|gemspec|eval_gemfile)\b"
# {:name, "1.0"} or [name: "~> 1.0"]. Every project states `elixir: "~> 1.14"`.
_MIX = r'^[^#\n]*(\{\s*+:["\w]|\b(?!elixir:)\w++:\s*+"\s*+[~<>=])'
_YAML_DEPENDENCIES = r"^[^#\n]*\bdependencies\b"

_CHECKS: Mapping[str, _Check] = {
    "pyproject.toml": _toml(_pyproject),
    "setup.py": _mentions(r"require|\*\*"),
    "setup.cfg": _mentions(r"install_requires|extras_require"),
    "Pipfile": _toml(lambda data: data.get("packages")),
    "package.json": _package_json,
    "pom.xml": _always,
    "build.gradle": _mentions("dependencies"),
    "build.gradle.kts": _mentions("dependencies"),
    "go.mod": _always,
    "Cargo.toml": _toml(_cargo),
    ".csproj": _mentions(r"<PackageReference\b"),
    "paket.dependencies": _mentions(r"^[ \t]*+nuget\b"),  # trivy doesn't read its lock file
    "packages.config": _mentions(r"<package\b"),
    "composer.json": _composer,
    "Gemfile": _mentions(_GEMFILE),
    "gems.rb": _mentions(_GEMFILE),
    ".gemspec": _mentions(r"\badd_(runtime_)?dependency\b"),
    "pubspec.yaml": _mentions(_YAML_DEPENDENCIES),
    "mix.exs": _mentions(_MIX),
    "Package.swift": _mentions(r"\.package\b"),
    "Podfile": _mentions(r"^[^#\n]*\bpod\b"),
    "build.sbt": _mentions("libraryDependencies"),
    "conanfile.txt": _mentions("requires"),
    "conanfile.py": _mentions("requires"),
    "environment.yml": _conda,
    "environment.yaml": _conda,
}


# ---- Did a scanner read them? ------------------------------------------------------------------

# Which lock files (by the type trivy gives them) answer for a declaration in the same folder,
# and which also for the folders below, because the tool has workspaces with a single lock file.
_PYTHON = ({"pip", "pipenv", "poetry", "uv", "pylock"}, {"uv"})
_GRADLE = ({"gradle"}, set[str]())
_LOCKS: Mapping[str, tuple[set[str], set[str]]] = {
    "pyproject.toml": _PYTHON,
    "setup.py": _PYTHON,
    "setup.cfg": _PYTHON,
    "Pipfile": _PYTHON,
    "package.json": ({"npm", "yarn", "pnpm", "bun"}, {"npm", "yarn", "pnpm", "bun"}),
    "build.gradle": _GRADLE,
    "build.gradle.kts": _GRADLE,
    "Cargo.toml": ({"cargo"}, {"cargo"}),
    "composer.json": ({"composer"}, set()),
    "Gemfile": ({"bundler"}, set()),
    ".gemspec": ({"bundler"}, set()),
    "pubspec.yaml": ({"pub"}, {"pub"}),
    "mix.exs": ({"hex"}, {"hex"}),
    "Package.swift": ({"swift"}, set()),
    "Podfile": ({"cocoapods"}, set()),
    "build.sbt": ({"sbt"}, {"sbt"}),
    "conanfile.txt": ({"conan"}, set()),
    "conanfile.py": ({"conan"}, set()),
}


def unread_dependencies(
    inventory: Inventory, files_read: Mapping[str, str]
) -> tuple[list[str], list[str]]:
    """Compare the inventory with what a dependency scanner says it read.

    Args:
        inventory:  From `take_inventory`.
        files_read: Path → type of each file the scanner read.

    Returns:
        (files nobody read, files not read themselves but answered for by a lock file)
    """
    partly = {file.path for file in inventory.dependency_files if not file.pinned}
    read = {path: kind for path, kind in files_read.items() if path not in partly}
    unread: list[str] = []
    answered_for: list[str] = []
    for path in (file.path for file in inventory.dependency_files):
        if path in read:
            continue
        (answered_for if _has_lock(path, read) else unread).append(path)
    return unread, answered_for


def _has_lock(path: str, read: Mapping[str, str]) -> bool:
    folder, _, name = path.rpartition("/")
    is_requirements = _is_requirements(name, folder.rpartition("/")[2])
    if _kind_of(name) == ".csproj":
        # By name, because trivy gives packages.config, of older projects, the same type.
        # Directory.Packages.props doesn't count: trivy leaves out versions given by a variable,
        # and the file doesn't name what the packages themselves pull in.
        return f"{folder}/packages.lock.json".lstrip("/") in read
    beside, above = _PYTHON if is_requirements else _LOCKS.get(_kind_of(name), (set(), set()))
    for lock, kind in read.items():
        lock_folder = lock.rpartition("/")[0]
        if lock_folder == folder and kind in beside:
            return True
        if kind in above and (not lock_folder or folder.startswith(f"{lock_folder}/")):
            return True
    return False


def unchecked_sources(inventory: Inventory, files_read: Iterable[str]) -> list[str]:
    """Kinds of source file of which a code scanner read none, e.g. ["8 .java", "1 .js"]."""
    seen = {Path(path).suffix.lower() for path in files_read}
    missed = [(n, suffix) for suffix, n in inventory.source_files.items() if suffix not in seen]
    return [f"{n} {suffix}" for n, suffix in sorted(missed, key=lambda item: (-item[0], item[1]))]
