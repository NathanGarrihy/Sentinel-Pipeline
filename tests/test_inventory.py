"""What counts as declaring dependencies, and what counts as having read them.

The rules for what trivy leaves out were tried on the real trivy 0.69.3.
"""

import time
from pathlib import Path

import pytest

from sentinel.core.inventory import take_inventory, unread_dependencies
from tests.helpers import make_inventory


def _write(root: Path, name: str, text: str = "") -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _found(root: Path) -> dict[str, bool]:
    return {file.path: file.pinned for file in take_inventory(str(root)).dependency_files}


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("pyproject.toml", '[project]\ndependencies = ["flask"]'),
        ("pyproject.toml", '[project.optional-dependencies]\nweb = ["flask"]'),
        ("pyproject.toml", '[project]\ndynamic = ["dependencies"]'),
        ("pyproject.toml", '[tool.poetry.dependencies]\npython = "^3.12"\nflask = "*"'),
        ("pyproject.toml", "not toml ["),
        ("pyproject.toml", 'project = "text"'),
        ("setup.py", 'setup(install_requires=["flask"])'),
        ("setup.cfg", "[options]\ninstall_requires =\n  flask"),
        ("Pipfile", '[packages]\nflask = "*"'),
        ("package.json", '{"dependencies": {"lodash": "4"}}'),
        ("package.json", '{"dependencies": '),
        ("package.json", "[]"),
        ("package.json", "[" * 100_000),
        ("pom.xml", "<project/>"),
        ("go.mod", "module a"),
        ("Cargo.toml", '[target."cfg(unix)".dependencies]\nlibc = "0.2"'),
        ("build.gradle", "dependencies { implementation 'a:b:1' }"),
        ("requirements/base.txt", "flask"),
    ],
)
def test_declares(tmp_path: Path, name: str, text: str) -> None:
    _write(tmp_path, f"service/{name}", text)
    assert list(_found(tmp_path)) == [f"service/{name}"]


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("pyproject.toml", "[tool.ruff]\nline-length = 99"),
        ("pyproject.toml", '[project]\ndependencies = []\n[dependency-groups]\ndev = ["pytest"]'),
        ("setup.py", "from setuptools import setup\nsetup()"),
        ("package.json", '{"type": "module", "devDependencies": {"jest": "29"}}'),
        ("Cargo.toml", '[package]\nname = "a"'),
        ("requirements.txt", "# nothing\n\n--index-url https://pypi.org/simple\n-e .\n"),
        ("notes.txt", "flask"),
    ],
)
def test_declares_nothing(tmp_path: Path, name: str, text: str) -> None:
    _write(tmp_path, name, text)
    assert _found(tmp_path) == {}


@pytest.mark.parametrize(
    ("line", "pinned"),
    [
        ("flask==3.0.0", True),
        ("Flask[async] == 3.0.0 ; python_version > '3'  # why", True),
        ("flask==3.0.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb", True),
        ("-r ../common/requirements.txt\nflask==3.0.0", True),
        ("-c constraints.txt\nflask==3.0.0", True),
        ("flask", False),
        ("flask>=3", False),
        ("flask==3.*", False),
        ("flask===3.0.0", False),
        ("flask==3.0.0\nidna", False),
        ("flask @ https://example.com/flask.whl", False),
        ("-r base.in", False),
        ("-e git+https://example.com/x.git#egg=x", False),
        ("\x00", False),
    ],
)
def test_pinned(tmp_path: Path, line: str, pinned: bool) -> None:
    _write(tmp_path, "requirements.txt", line)
    assert _found(tmp_path) == {"requirements.txt": pinned}


@pytest.mark.parametrize(
    "line",
    [
        "flask" + " " * 100_000 + "x",
        "flask==3.0.0" + " " * 100_000 + "x",
        "flask==3.0.0 ;" + " --hash=x" * 20_000 + " a#b",
        "-r" + "=" * 100_000 + " a b",
    ],
    ids=["before-version", "after-version", "hashes", "include"],
)
def test_a_hostile_line_does_not_stall_the_gate(line: str, tmp_path: Path) -> None:
    _write(tmp_path, "requirements.txt", line)
    start = time.perf_counter()
    assert _found(tmp_path) == {"requirements.txt": False}
    assert time.perf_counter() - start < 2  # milliseconds; most of a minute if it is quadratic


def test_undecodable_file_counts_as_declaring(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_bytes(b"\xff\xfe\x00")
    assert _found(tmp_path) == {"package.json": False}


def test_folders_left_out_are_named(tmp_path: Path) -> None:
    _write(tmp_path, "web/node_modules/a/package.json", '{"dependencies": {"b": "1"}}')
    _write(tmp_path, ".git/requirements.txt", "flask")
    inventory = take_inventory(str(tmp_path))
    assert inventory.dependency_files == ()
    assert inventory.skipped == ("web/node_modules",)


def test_source_files_are_counted(tmp_path: Path) -> None:
    for name in ("a.py", "b/c.PY", "d.java", "README.md"):
        _write(tmp_path, name)
    assert take_inventory(str(tmp_path)).source_files == {".java": 1, ".py": 2}


def test_an_image_or_a_file_is_not_looked_into(tmp_path: Path) -> None:
    _write(tmp_path, "requirements.txt", "flask")
    for target in ("alpine:3", str(tmp_path / "requirements.txt")):
        inventory = take_inventory(target)
        assert (inventory.kind, inventory.dependency_files) == ("other", ())


def test_links_are_not_followed(tmp_path: Path) -> None:
    _write(tmp_path, "outside/requirements.txt", "flask")
    root = tmp_path / "root"
    root.mkdir()
    try:
        (root / "folder").symlink_to(tmp_path / "outside", target_is_directory=True)
        (root / "package.json").symlink_to(tmp_path / "nowhere")
    except OSError:
        pytest.skip("this system does not let us make links")
    assert _found(root) == {"package.json": False}


@pytest.mark.parametrize(
    ("declared", "lock", "kind", "is_read"),
    [
        ("pyproject.toml", "uv.lock", "uv", True),
        ("pyproject.toml", "requirements.txt", "pip", True),
        ("services/a/pyproject.toml", "uv.lock", "uv", True),
        ("requirements-dev.txt", "requirements.txt", "pip", True),
        ("web/app/package.json", "web/yarn.lock", "yarn", True),
        ("go.mod", "go.mod", "gomod", True),
        # Only uv has a lock file for several Python projects at once
        ("services/a/pyproject.toml", "requirements.txt", "pip", False),
        ("web2/package.json", "web/package-lock.json", "npm", False),
        ("package.json", "web/package-lock.json", "npm", False),
        ("package.json", "requirements.txt", "pip", False),
        ("a/pom.xml", "pom.xml", "pom", False),
        ("a/go.mod", "go.mod", "gomod", False),
    ],
)
def test_which_lock_file_answers_for_what(
    declared: str, lock: str, kind: str, is_read: bool
) -> None:
    unread, _ = unread_dependencies(make_inventory(pinned=(declared,)), {lock: kind})
    assert unread == ([] if is_read else [declared])


def test_a_partly_read_file_answers_for_nothing() -> None:
    inventory = make_inventory("requirements.txt", pinned=("pyproject.toml",))
    unread, _ = unread_dependencies(inventory, {"requirements.txt": "pip"})
    assert unread == ["pyproject.toml", "requirements.txt"]
