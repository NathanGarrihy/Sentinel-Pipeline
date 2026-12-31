"""What is there to check, and what did no scanner check?

A scanner that finds no file it understands reports success. So Sentinel takes its own
inventory of the target, before the scan, and compares it with what the scanners say they read.

The files come from the code being judged. They are only parsed as data, and one that can't be
parsed counts as declaring dependencies: at worst that blocks a release that was fine.

A lock file only answers for a declaration if it has the declared packages. It may be out of
date, and trivy leaves packages out even of a good one, without saying so. Seen with 0.77.0:
optional packages with pnpm. Seen with 0.69.3, and mended since: what only a member of a uv
workspace needs, extras of Poetry 2, renamed crates.

Not counted: dependencies that are only for development (npm "devDependencies", Python
"dependency-groups" and extras called "dev" or "test", Composer "require-dev", Dart
"dev_dependencies"). Trivy leaves most of those out by design.
"""

import codecs
import json
import os
import re
import tomllib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any, NamedTuple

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
# Those that semgrep reads as Python
_PYTHON_SUFFIXES = {".py", ".pyi"}


def take_inventory(target: str) -> Inventory:
    """List what the target declares. Links are not followed, as in `tree_digest`."""
    root = Path(target)
    if not root.is_dir():
        return Inventory(
            kind="other",
            dependency_files=(),
            source_files={},
            skipped=(),
            out_of_reach=(),
            marked=(),
            utf_16=(),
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
            declares, pinned, names_in_it = _examine(path, check)
            if path.suffix.lower() in _DOTNET_PROJECTS:
                declares = declares or any(here.is_relative_to(above) for above in dotnet_shared)
            if declares:
                packages = {_comparable(clean(package), name) for package in names_in_it}
                declared.append(
                    DependencyFile(
                        path=_relative(path, root), pinned=pinned, names=tuple(sorted(packages))
                    )
                )
    return Inventory(
        kind="folder",
        dependency_files=tuple(sorted(declared, key=lambda file: file.path)),
        source_files=dict(sorted(sources.items())),
        skipped=tuple(sorted(skipped)),
        out_of_reach=tuple(sorted(out_of_reach)),
        marked=_marked_python(root),
        utf_16=_utf_16_text(root),
    )


def _marked_python(root: Path) -> tuple[str, ...]:
    """Python files that start with a UTF-8 byte order mark. Python itself ignores the mark.

    Semgrep takes it for a part of the first name. Seen with 1.157.0 and 1.190.0: `eval(x)` right
    after it is not found, and there is no error. Of the other languages tried, none had this.
    Files that begin with something else, such as a comment, are read well, but telling them apart
    would mean to know how semgrep reads Python. Folders of installed packages are looked into,
    because semgrep reads those as well.
    """
    return tuple(sorted(
        _relative(path, root)
        for path in _files(root)
        if path.suffix.lower() in _PYTHON_SUFFIXES
        and _start_of(path, len(codecs.BOM_UTF8)) == codecs.BOM_UTF8
    ))


# Not more than this is read of a file, to look for text in UTF-16
_READ_LIMIT = 10_000_000
# How a file in UTF-16 or UTF-32 starts, if it has a byte order mark
_WIDE_MARKS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE, codecs.BOM_UTF32_BE)
# Characters of western languages in UTF-16, 8 or more in a row
_WIDE_TEXT = re.compile(
    rb"(?:[\t\r\n\x20-\x7e\xa0-\xff]\0){8,}+|(?:\0[\t\r\n\x20-\x7e\xa0-\xff]){8,}+"
)
# What text doesn't have, but nearly every program, archive or database does
_CONTROL = re.compile(rb"[\0-\x06\x0b\x0e-\x1a\x1c-\x1f\x7f]")
_CONTROL_BUT_NULL = re.compile(rb"[\x01-\x06\x0b\x0e-\x1a\x1c-\x1f\x7f]")


def _utf_16_text(root: Path) -> tuple[str, ...]:
    """Files with text in UTF-16, which Windows PowerShell 5.1 writes with ">".

    Trivy takes them for binary files. Seen with 0.69.3 and 0.77.0: a key in one is not reported.
    Nor is it if the file starts as normal text, and only what ">>" added to it is UTF-16.
    `node_modules` is left out, because trivy looks for no secrets there anyway.
    """
    return tuple(sorted(
        _relative(path, root)
        for path in _files(root)
        if "node_modules" not in path.relative_to(root).parts[:-1] and _has_utf_16(path)
    ))


def _has_utf_16(path: Path) -> bool:
    start = _start_of(path, 8192)
    if start.startswith(_WIDE_MARKS):
        return True
    if _CONTROL_BUT_NULL.search(start):
        return False  # a binary file; many have some text in UTF-16
    data = _start_of(path, _READ_LIMIT)
    if b"\0" not in data:
        return False
    rest, found = _WIDE_TEXT.subn(b"", data)
    return found > 0 and not _CONTROL.search(rest)


def _files(root: Path) -> Iterator[Path]:
    """Every file that `tree_digest` reads."""
    for folder, subfolders, names in os.walk(root, onerror=_raise):
        here = Path(folder)
        if here == root and ".git" in subfolders:
            subfolders.remove(".git")
        for name in names:
            path = here / name
            if path.is_file() and not path.is_symlink():  # reading a pipe could hang
                yield path


def _start_of(path: Path, size: int) -> bytes:
    with path.open("rb") as stream:
        return stream.read(size)


def _raise(error: OSError) -> None:
    raise error


def _relative(path: Path, root: Path) -> str:
    """In the form that scanner reports are compared in (see `clean`)."""
    return clean(path.relative_to(root).as_posix())


# ---- Does this file declare dependencies? ------------------------------------------------------

class _Declared(NamedTuple):
    any: bool
    pinned: bool = True
    names: Iterable[str] = ()  # those that can be told; empty if none can


_Check = Callable[[str], _Declared]


def _examine(path: Path, check: _Check) -> _Declared:
    if path.is_symlink() or not path.is_file():
        return _Declared(True, False)  # scanners don't follow it either
    try:
        text = path.read_text(encoding="utf-8-sig")
        if "\0" in text:
            return _Declared(True, False)  # another encoding, such as UTF-16, or not text at all
        return check(text)
    except (ValueError, TypeError, AttributeError, RecursionError):
        return _Declared(True, False)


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
        return _examine(path, _mentions(r"<PackageReference\b")).any
    return name == "directory.packages.props" and _examine(
        path, _mentions(r"<GlobalPackageReference\b")
    ).any


def _is_requirements(name: str, folder: str) -> bool:
    """requirements.txt, requirements-dev.txt, requirements/base.txt, and .in for pip-tools"""
    in_name = name.startswith("requirements") or folder == "requirements"
    return in_name and name.endswith((".txt", ".in"))


# The only form trivy reads in full: one exact version, maybe with a marker and hashes. It skips
# a line with anything else than names between the brackets, without a word.
# "*+" and "++" never give back what they matched. With plain "*" and "+", one very long line made
# to almost match would keep the gate busy for hours.
_PINNED = re.compile(
    r"[\w.-]++\s*+(\[[\w\s,.-]*+\]\s*+)?==\s*+[^\s*,;=]++(\s*+;[^#]*+|(\s++--hash[= ]\S++)*+)",
    re.ASCII,
)


# How a requirement starts: the name, and then anything that can follow one. A path or an
# address doesn't fit.
_NAME = re.compile(r"\s*+([A-Za-z0-9][\w.-]*+)\s*+(?=[\[(<>=!~;@,]|\Z)", re.ASCII)


def _names_of(requirements: Iterable[str]) -> set[str]:
    return {match[1] for match in map(_NAME.match, requirements) if match}


def _requirements(text: str) -> _Declared:
    lines = [
        re.sub(r"(^|\s)#.*", "", line).strip()
        for line in re.sub(r"\\\r?\n", " ", text).splitlines()
    ]
    declared = [line for line in lines if line and not _is_harmless_option(line)]
    pinned = all(_PINNED.fullmatch(line) for line in declared)
    names = _names_of(line.split("--hash")[0] for line in declared)
    return _Declared(bool(declared), pinned, names)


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


def _toml(check: Callable[[dict[str, Any]], _Declared]) -> _Check:
    return lambda text: check(tomllib.loads(text))


# By convention not needed to run the program, like the other development-only dependencies.
_DEVELOPMENT_EXTRAS = {"dev", "develop", "development", "test", "tests", "testing", "doc", "docs",
                       "lint", "typing"}


def _pyproject(data: dict[str, Any]) -> _Declared:
    project = data.get("project", {})
    dynamic = {"dependencies", "optional-dependencies"}.intersection(project.get("dynamic", ()))
    poetry = set(data.get("tool", {}).get("poetry", {}).get("dependencies", {})) - {"python"}
    extras = project.get("optional-dependencies", {})
    names = _names_of(project.get("dependencies", ())) | poetry
    for extra, requirements in extras.items():
        if extra.lower() not in _DEVELOPMENT_EXTRAS:
            names |= _names_of(requirements)
    names.discard(project.get("name"))  # an extra that takes in other extras of the project
    declares = project.get("dependencies") or any(extras.values()) or dynamic or poetry
    return _Declared(bool(declares), names=names)


def _pipfile(data: dict[str, Any]) -> _Declared:
    packages = data.get("packages")
    return _Declared(bool(packages), names=packages or ())


def _cargo(data: dict[str, Any]) -> _Declared:
    """What a build script needs counts as declared, but trivy leaves it out, so no names."""
    tables = [data, *data.get("target", {}).values()]
    needed: list[tuple[str, Any]] = []
    for table in tables:
        needed += table.get("dependencies", {}).items()
    return _Declared(
        bool(needed) or any(table.get("build-dependencies") for table in tables),
        names=[s.get("package", name) if isinstance(s, dict) else name for name, s in needed],
    )


# Folders of the project itself. An archive (file:x.tgz) is not one.
_LOCAL = re.compile(r"(file|link|portal|workspace):(?!.*\.(tgz|tar|gz)\s*\Z)", re.I | re.S)


def _package_json(text: str) -> _Declared:
    data = json.loads(text)
    needed = {**(data.get("dependencies") or {}), **(data.get("optionalDependencies") or {})}
    names = []
    for name, version in needed.items():
        if _LOCAL.match(str(version)):
            continue
        # "short": "npm:the-real-name@1.0.0"
        other = re.match(r"npm:(@?[^@]+)", str(version))
        names.append(other[1] if other else name)
    # Yarn's lock file doesn't have the peers: whoever uses the package brings them.
    return _Declared(bool(needed or data.get("peerDependencies")), names=names)


def _composer(text: str) -> _Declared:
    """Packages are "vendor/name". "php" and "ext-json" are what the machine must provide."""
    packages = [name for name in json.loads(text).get("require", ()) if "/" in name]
    # "psr/log-implementation" is no package but a role, which some other package fills
    names = [name for name in packages if not name.endswith("-implementation")]
    return _Declared(bool(packages), names=names)


# An attribute may hold ">", as in Condition="'$(A)' > '1'"
_PACKAGE_REFERENCE = re.compile(
    r"""<PackageReference\b((?:[^<>"']++|"[^"<]*+"|'[^'<]*+')*+)""", re.ASCII
)


def _dotnet_project(text: str) -> _Declared:
    declares = "<PackageReference" in text
    # Other markup may hold a "<!--" that starts no comment, and would hide what follows it
    if not re.search(r"<[?!](?!--|xml\s)", text):
        text = re.sub(r"<!--(?:.*?-->|.*\Z)", "", text, flags=re.DOTALL)
    names: list[str] = []
    for tag in _PACKAGE_REFERENCE.finditer(text):
        if include := re.search(r"""(?<!\S)Include\s*+=\s*+(["'])(.*?)\1""", tag[1], re.DOTALL):
            names += [name.strip() for name in include[2].split(";")]
    # "$(Name)" is a variable
    known = [name for name in names if name and "$(" not in name]
    return _Declared(declares, names=known)


def _mentions(pattern: str) -> _Check:
    """For formats that are programs, or too loose to parse."""
    return lambda text: _Declared(re.search(pattern, text, re.MULTILINE) is not None)


def _conda(text: str) -> _Declared:
    """Trivy lists these packages but has no vulnerability data for them, so never "read"."""
    return _Declared(re.search(_YAML_DEPENDENCIES, text, re.MULTILINE) is not None, False)


# Finished packages. `trivy fs` doesn't open them: it expects a lock file to name them.
_PACKAGES = {".jar", ".war", ".ear", ".aar", ".whl", ".egg", ".nupkg", ".gem"}
# Nearly every Gradle or Maven project commits one of these. They start the build tool.
_BUILD_TOOLS = ("/gradle/wrapper/gradle-wrapper.jar", "/.mvn/wrapper/maven-wrapper.jar")


def _never_opened(text: str) -> _Declared:
    return _Declared(True, False)


def _always(text: str) -> _Declared:
    """Trivy lists these even when they declare nothing, so there is no need to look."""
    return _Declared(True)


# Looser than the usual form, because these files are programs. "[^#\n]*" leaves comments out.
_GEMFILE = r"^[^#\n]*\b(gem|gemspec|eval_gemfile)\b"
# {:name, "1.0"} or [name: "~> 1.0"]. Every project states `elixir: "~> 1.14"`.
_MIX = r'^[^#\n]*(\{\s*+:["\w]|\b(?!elixir:)\w++:\s*+"\s*+[~<>=])'
_YAML_DEPENDENCIES = r"^[^#\n]*\bdependencies\b"

_CHECKS: Mapping[str, _Check] = {
    "pyproject.toml": _toml(_pyproject),
    "setup.py": _mentions(r"require|\*\*"),
    "setup.cfg": _mentions(r"install_requires|extras_require"),
    "Pipfile": _toml(_pipfile),
    "package.json": _package_json,
    "pom.xml": _always,
    "build.gradle": _mentions("dependencies"),
    "build.gradle.kts": _mentions("dependencies"),
    "go.mod": _always,
    "Cargo.toml": _toml(_cargo),
    ".csproj": _dotnet_project,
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


class Comparison(NamedTuple):
    """What a dependency scanner read of what there was to read."""

    unread: list[str]  # files that nobody read, or not fully
    answered_for: list[str]  # files not read themselves but answered for by a lock file
    missing: dict[str, list[str]]  # unread file → what it declares and its lock file doesn't have


def compare_dependencies(
    inventory: Inventory, files_read: Mapping[str, str], packages: Mapping[str, frozenset[str]]
) -> Comparison:
    """Compare the inventory with what a dependency scanner says it read.

    Args:
        inventory:  From `take_inventory`.
        files_read: Path → type of each file the scanner read.
        packages:   Path → names of the packages it found in there.
    """
    partly = {file.path for file in inventory.dependency_files if not file.pinned}
    read = {path: kind for path, kind in files_read.items() if path not in partly}
    result = Comparison([], [], {})
    for file in inventory.dependency_files:
        if file.path in read:
            continue
        locks = _locks_for(file.path, read)
        name = file.path.rpartition("/")[2]
        found = {_comparable(p, name) for lock in locks for p in packages.get(lock, ())}
        missing = [package for package in file.names if package not in found]
        if locks and not missing:
            result.answered_for.append(file.path)
            continue
        result.unread.append(file.path)
        if locks:
            result.missing[file.path] = missing
    return result


def _comparable(package: str, declared_in: str) -> str:
    """The form in which two spellings of a package name are equal, if they are the same."""
    kind = _kind_of(declared_in)
    if kind in ("package.json", "Cargo.toml"):
        return package
    if kind in (".csproj", "composer.json"):
        return package.lower()
    return re.sub(r"[-_.]+", "-", package).lower()


def _locks_for(path: str, read: Mapping[str, str]) -> list[str]:
    """The lock files, among the files read, that answer for the declarations in `path`."""
    folder, _, name = path.rpartition("/")
    if _kind_of(name) == ".csproj":
        # By name, because trivy gives packages.config, of older projects, the same type.
        # Directory.Packages.props doesn't count: trivy leaves out versions given by a variable,
        # and the file doesn't name what the packages themselves pull in.
        lock = f"{folder}/packages.lock.json".lstrip("/")
        return [lock] if lock in read else []
    is_requirements = _is_requirements(name, folder.rpartition("/")[2])
    beside, above = _PYTHON if is_requirements else _LOCKS.get(_kind_of(name), (set(), set()))
    locks = []
    for lock, kind in read.items():
        lock_folder = lock.rpartition("/")[0]
        is_above = not lock_folder or folder.startswith(f"{lock_folder}/")
        if (lock_folder == folder and kind in beside) or (kind in above and is_above):
            locks.append(lock)
    return locks


def unchecked_sources(inventory: Inventory, files_read: Iterable[str]) -> list[str]:
    """Kinds of source file of which a code scanner read none, e.g. ["8 .java", "1 .js"]."""
    seen = {Path(path).suffix.lower() for path in files_read}
    missed = [(n, suffix) for suffix, n in inventory.source_files.items() if suffix not in seen]
    return [f"{n} {suffix}" for n, suffix in sorted(missed, key=lambda item: (-item[0], item[1]))]
