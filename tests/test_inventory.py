"""What counts as declaring dependencies, and what counts as having read them.

The rules for what trivy leaves out were tried on the real trivy 0.69.3 and 0.77.0.
"""

import codecs
import itertools
import time
from pathlib import Path

import pytest

from sentinel.core.inventory import compare_dependencies, take_inventory
from sentinel.core.parsers.trivy import TrivyParser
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
        ("requirements.in", "flask"),
        ("App.csproj", '<Project><PackageReference Include="A" Version="1" /></Project>'),
        ("App.FSPROJ", '<PackageReference\nInclude="A" />'),
        ("packages.config", '<packages><package id="A" version="1" /></packages>'),
        ("Packages.Config", '<packages><package id="A" version="1" /></packages>'),
        ("composer.json", '{"require": {"php": ">=8", "guzzlehttp/guzzle": "^7"}}'),
        ("composer.json", '{"require": '),
        ("Gemfile", 'source "https://rubygems.org"\ngroup :web do\n  gem "rack"\nend'),
        ("Gemfile", "gemspec"),
        ("gems.rb", 'gem "rack"'),
        ("a.gemspec", 's.add_dependency "rack"'),
        ("a.gemspec", 's.add_runtime_dependency "rack"'),
        ("pubspec.yaml", "name: a\ndependencies:\n  http: ^1.0.0"),
        ("mix.exs", 'defp deps, do: [{:phoenix, "~> 1.6"}]'),
        ("Package.swift", '.package(url: "https://example.com/a.git", from: "2.0.0")'),
        ("Podfile", "target 'A' do\n  pod 'AFNetworking'\nend"),
        ("build.sbt", 'libraryDependencies += "a" %% "b" % "1"'),
        ("conanfile.txt", "[requires]\nzlib/1.2.11"),
        ("conanfile.py", 'def requirements(self):\n    self.requires("zlib/1.2.11")'),
        ("environment.yml", "dependencies:\n  - openssl=1.1.1"),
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
        ("App.csproj", '<Project><ProjectReference Include="../B/B.csproj" /></Project>'),
        ("packages.config", "<packages></packages>"),
        ("composer.json", '{"require": {"php": ">=8", "ext-json": "*"}}'),
        ("composer.json", '{"require-dev": {"a/b": "1"}}'),
        ("composer.json", '{"require": []}'),
        ("Gemfile", '# gem "rack"\nsource "https://rubygems.org"'),
        ("a.gemspec", 's.add_development_dependency "rspec"'),
        ("pubspec.yaml", "name: a\ndev_dependencies:\n  test: any"),
        ("mix.exs", 'defp deps do\n  [\n    # {:dep_from_hexpm, "~> 0.3.0"}\n  ]\nend'),
        ("Package.swift", 'let package = Package(name: "a")'),
        ("environment.yml", "production:\n  url: https://example.com"),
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
        ("flask[async, dot-env]==3.0.0", True),
        ("flask[a;b]==3.0.0", False),  # trivy 0.77.0 skips it without a word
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


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("mix.exs", 'defp deps, do: [{ :phoenix, "~> 1.6" }]'),
        ("mix.exs", 'defp deps, do: [{:"my-dep", "~> 1.6"}]'),
        ("mix.exs", 'defp deps, do: [phoenix: "~> 1.6"]'),
        ("Gemfile", "%w[rack rails].each { |name| gem name }"),
        ("Podfile", "%w[A B].each { |name| pod name }"),
        ("pubspec.yaml", "  name: a\n  dependencies:\n    http: any"),
        ("pubspec.yaml", '{"name": "a", "dependencies": {"http": "any"}}'),
        ("environment.yml", '{"dependencies": ["openssl=1.1.1"]}'),
        ("paket.dependencies", "source https://api.nuget.org/v3/index.json\nnuget A.B"),
    ],
)
def test_other_ways_to_write_the_same(tmp_path: Path, name: str, text: str) -> None:
    _write(tmp_path, name, text)
    assert list(_found(tmp_path)) == [name]


def test_an_unusual_encoding_counts_as_declaring(tmp_path: Path) -> None:
    """UTF-16 without a mark at the start is also valid UTF-8: every other character is NUL."""
    text = '<?xml version="1.0" encoding="utf-16"?><PackageReference Include="A" />'
    (tmp_path / "App.csproj").write_bytes(text.encode("utf-16-le"))
    assert list(_found(tmp_path)) == ["App.csproj"]


def test_an_ordinary_mix_file_declares_nothing(tmp_path: Path) -> None:
    text = 'def project do\n  [app: :a, version: "0.1.0", elixir: "~> 1.14", deps: deps()]\nend'
    _write(tmp_path, "mix.exs", text)
    assert _found(tmp_path) == {}


DOTNET = '<Project><PackageReference Include="A" Version="1" /></Project>'


def test_a_dotnet_project_inherits_from_the_folders_above(tmp_path: Path) -> None:
    """MSBuild adds what Directory.Build.props says to every project below it."""
    _write(tmp_path, "src/Directory.Build.props", DOTNET)
    _write(tmp_path, "src/deep/er/A.csproj", "<Project/>")
    _write(tmp_path, "src/B.csproj", "<Project/>")
    _write(tmp_path, "other/C.csproj", "<Project/>")
    assert list(_found(tmp_path)) == ["src/B.csproj", "src/deep/er/A.csproj"]


def test_central_versions_declare_only_what_every_project_gets(tmp_path: Path) -> None:
    _write(tmp_path, "Directory.Packages.props", '<PackageVersion Include="A" Version="1" />')
    _write(tmp_path, "A.csproj", "<Project/>")
    assert _found(tmp_path) == {}
    _write(tmp_path, "Directory.Packages.props", '<GlobalPackageReference Include="A" />')
    assert list(_found(tmp_path)) == ["A.csproj"]


def test_packages_that_composer_installed_are_not_declarations(tmp_path: Path) -> None:
    _write(tmp_path, "vendor/a/b/composer.json", '{"require": {"c/d": "1"}}')
    assert list(_found(tmp_path)) == ["vendor/a/b/composer.json"]
    _write(tmp_path, "vendor/composer/installed.json", "{}")
    assert _found(tmp_path) == {}
    assert take_inventory(str(tmp_path)).skipped == ("vendor",)


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("mix.exs", "{:" * 50_000),
        ("mix.exs", "{:a" + " " * 100_000 + "x"),
        ("mix.exs", "\n" * 100_000),
        ("Gemfile", "\n" * 100_000 + " " * 100_000 + "x"),
        ("pubspec.yaml", ("dependencies" + " " * 1_000) * 100),
        ("Package.swift", (".package" + " " * 1_000) * 100),
        ("paket.dependencies", "\n" * 100_000),
        ("mix.exs", "a: " * 50_000),
        ("mix.exs", "a:" + "\n" * 100_000),
        ("mix.exs", "a" * 100_000),
        ("mix.exs", "{\n" * 50_000),
        ("Gemfile", "a " * 50_000),
        ("Podfile", "a " * 50_000),
        ("environment.yml", "a " * 50_000),
        ("App.csproj", "<PackageReferenc" * 10_000),
        ("a.gemspec", "add_" * 25_000),
        ("App.csproj", "<!--" * 50_000),
        ("App.csproj", "<!---->" * 50_000),
        ("App.csproj", '<PackageReference "' * 20_000),
        ("App.csproj", "<PackageReference " + 'Include="' * 20_000),
        ("App.csproj", "<PackageReference " + "Include= " * 20_000),
        ("requirements.in", "a" + " " * 100_000 + "x"),
        ("requirements.in", "a-" * 50_000 + "/"),
        ("package.json", '{"dependencies": {"a": "file:' + ".tgz" * 50_000 + 'x"}}'),
    ],
    ids=lambda value: value[:12].strip() or "blank",
)
def test_a_hostile_project_file_does_not_stall_the_gate(
    tmp_path: Path, name: str, text: str
) -> None:
    _write(tmp_path, name, text)
    start = time.perf_counter()
    take_inventory(str(tmp_path))
    assert time.perf_counter() - start < 2


def test_undecodable_file_counts_as_declaring(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_bytes(b"\xff\xfe\x00")
    assert _found(tmp_path) == {"package.json": False}


def test_folders_left_out_are_named(tmp_path: Path) -> None:
    _write(tmp_path, "web/node_modules/a/package.json", '{"dependencies": {"b": "1"}}')
    _write(tmp_path, ".git/requirements.txt", "flask")
    inventory = take_inventory(str(tmp_path))
    assert inventory.dependency_files == ()
    assert inventory.skipped == ("web/node_modules",)


def test_folders_that_trivy_never_enters_are_named(tmp_path: Path) -> None:
    for name in ("dev/a/b.txt", "src/proc/c.txt", "development/d.txt"):
        (tmp_path / name).parent.mkdir(parents=True)
        (tmp_path / name).write_text("x")
    (tmp_path / "sys").mkdir()  # empty, so nothing to miss
    (tmp_path / "proc").write_text("a file, not a folder")
    assert take_inventory(str(tmp_path)).out_of_reach == ("dev",)


def test_the_starter_of_the_build_tool_is_not_a_dependency(tmp_path: Path) -> None:
    for folder in ("app/gradle/wrapper", "lib"):
        (tmp_path / folder).mkdir(parents=True)
        (tmp_path / folder / "gradle-wrapper.jar").write_bytes(b"PK")
    declared = take_inventory(str(tmp_path)).dependency_files
    assert [(f.path, f.pinned) for f in declared] == [("lib/gradle-wrapper.jar", False)]


def test_source_files_are_counted(tmp_path: Path) -> None:
    for name in ("a.py", "b/c.PY", "d.java", "README.md"):
        _write(tmp_path, name)
    assert take_inventory(str(tmp_path)).source_files == {".java": 1, ".py": 2}


def test_python_files_with_a_byte_order_mark_are_named(tmp_path: Path) -> None:
    mark = b"\xef\xbb\xbf"
    for name in ("a.py", "b/c.PY", "d.pyi", ".venv/e.py", "node_modules/f.py", "g.js"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_bytes(mark + b"eval(x)\n")
    (tmp_path / "plain.py").write_bytes(b"x = 1  # " + mark)
    (tmp_path / "empty.py").write_bytes(b"")
    marked = take_inventory(str(tmp_path)).marked
    assert marked == (".venv/e.py", "a.py", "b/c.PY", "d.pyi", "node_modules/f.py")


@pytest.mark.parametrize(
    ("content", "found"),
    [
        ("KEY=secret\r\n".encode("utf-16"), True),
        (codecs.BOM_UTF16_BE + "KEY=secret".encode("utf-16-be"), True),
        ("KEY=secret".encode("utf-32"), True),
        ("KEY=secret".encode("utf-16-le"), True),
        ("KEY=secret".encode("utf-16-be"), True),
        ("KEY=gr\u00fcezi".encode("utf-16-le"), True),
        (b"# caf\xc3\xa9\nA=1\n" + "KEY=secret\r\n".encode("utf-16-le"), True),  # echo >> .env
        (b"# text\n" * 5_000 + "KEY=secret\r\n".encode("utf-16-le") + b"B=2\n", True),
        (b"KEY=secret\n", False),
        ("KEY=gr\u00fcezi".encode(), False),
        (b"", False),
        (b"a.txt\0b.txt\0", False),  # find -print0
        (b"a.txt" + bytes(500) + b"content", False),  # tar
        (b"MZ\x90\0\x03\0" + "KEY=secret".encode("utf-16-le"), False),  # a Windows program
        (b"text " * 2_000 + b"\x01\x02" + "KEY=secret".encode("utf-16-le"), False),
    ],
    ids=itertools.count(),
)
def test_text_in_utf_16_is_named(tmp_path: Path, content: bytes, found: bool) -> None:
    (tmp_path / "new.env").write_bytes(content)
    assert take_inventory(str(tmp_path)).utf_16 == (("new.env",) if found else ())


def test_text_in_utf_16_is_looked_for_where_trivy_looks_for_secrets(tmp_path: Path) -> None:
    for name in ("a/b.txt", ".venv/c.py", "node_modules/d.js", ".git/e"):
        (tmp_path / name).parent.mkdir()
        (tmp_path / name).write_text("KEY=secret", encoding="utf-16")
    assert take_inventory(str(tmp_path)).utf_16 == (".venv/c.py", "a/b.txt")


@pytest.mark.parametrize(
    "unit", [b"a\0", b"a\0" * 7 + b"\0", b"\0a" * 7 + b"\0\0", b"\0", b"ab\0"], ids=range(5)
)
def test_a_large_file_does_not_stall_the_search_for_utf_16(tmp_path: Path, unit: bytes) -> None:
    (tmp_path / "a.bin").write_bytes((unit * (10_000_000 // len(unit) + 1))[:10_000_000])
    start = time.perf_counter()
    take_inventory(str(tmp_path))
    assert time.perf_counter() - start < 5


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
        ("src/App.csproj", "src/packages.lock.json", "nuget", True),
        ("packages.config", "packages.config", "nuget", True),
        ("composer.json", "composer.lock", "composer", True),
        ("Gemfile", "Gemfile.lock", "bundler", True),
        ("a.gemspec", "Gemfile.lock", "bundler", True),
        ("app/pubspec.yaml", "pubspec.lock", "pub", True),
        ("apps/a/mix.exs", "mix.lock", "hex", True),
        ("Package.swift", "Package.resolved", "swift", True),
        ("Podfile", "Podfile.lock", "cocoapods", True),
        ("core/build.sbt", "build.sbt.lock", "sbt", True),
        ("conanfile.py", "conan.lock", "conan", True),
        ("requirements.in", "requirements.txt", "pip", True),
        # Trivy leaves out versions given by a variable, and says nothing about what they pull in
        ("App.csproj", "Directory.Packages.props", "packages-props", False),
        # An old project's list of packages says nothing about a new project's references
        ("App.csproj", "packages.config", "nuget", False),
        ("src/App.csproj", "packages.lock.json", "nuget", False),
        ("lib/composer.json", "composer.lock", "composer", False),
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
    found = compare_dependencies(make_inventory(pinned=(declared,)), {lock: kind}, {})
    assert found.unread == ([] if is_read else [declared])


def test_conda_packages_are_listed_by_trivy_but_never_looked_up(tmp_path: Path) -> None:
    """Trivy 0.69.3 finds 3 flaws in flask 1.0 and PyYAML 5.3.1 by pip, and none by conda."""
    _write(tmp_path, "environment.yml", "dependencies:\n  - pip:\n    - flask==1.0")
    inventory = take_inventory(str(tmp_path))
    found = compare_dependencies(inventory, {"environment.yml": "conda-environment"}, {})
    assert found.unread == ["environment.yml"]


def test_lock_files_as_the_real_trivy_names_them() -> None:
    """Each project has a folder with a lock file ("ruby-lock") and mostly one without."""
    report = (Path(__file__).parent / "fixtures" / "trivy-more-ecosystems.json").read_text("utf-8")
    read = TrivyParser().parse(report, 0).files_read or {}
    names = {
        "nuget": "App.csproj",
        "composer": "composer.json",
        "ruby": "Gemfile",
        "dart": "pubspec.yaml",
        "elixir": "mix.exs",
        "swift": "Package.swift",
        "pods": "Podfile",
        "sbt": "build.sbt",
        "conan": "conanfile.txt",
    }
    locked = [f"{folder}-lock/{name}" for folder, name in names.items()]
    unlocked = [f"{folder}-none/{name}" for folder, name in names.items()]
    # Read by trivy, but only in part, or a kind of lock file that it doesn't know
    unlocked += ["nuget-props/App.csproj", "ruby-gemsrb/gems.rb"]
    declared = (*locked, *unlocked, "nuget-config/packages.config")
    found = compare_dependencies(make_inventory(pinned=declared), read, {})
    assert sorted(found.unread) == sorted(unlocked)


def test_a_partly_read_file_answers_for_nothing() -> None:
    inventory = make_inventory("requirements.txt", pinned=("pyproject.toml",))
    found = compare_dependencies(inventory, {"requirements.txt": "pip"}, {})
    assert found.unread == ["pyproject.toml", "requirements.txt"]


UV = """
[project]
name = "root-app"
dependencies = ["Typing_Extensions", "colorama; sys_platform=='win32'"%s]
[project.optional-dependencies]
extra = ["six"]
all = ["root-app[extra]"]
dev = ["not-in-the-lock-file"]
"""
NPM = """{
  "dependencies": {"is-odd": "3.0.1", "alias": "npm:is-number@7.0.0", "loc": "file:./local"%s},
  "optionalDependencies": {"fsevents": "2.3.3"},
  "peerDependencies": {"not-in-every-lock-file": "1"}
}"""
CARGO = """
[dependencies]
cfg-if = "1"
m = { path = "m" }
renamed = { package = "itoa", version = "1" }
[target.'cfg(windows)'.dependencies]
libc = "0.2"
"""


@pytest.mark.parametrize(
    ("name", "text", "missing"),
    [
        ("uv/pyproject.toml", UV % ', "member-lib"', []),
        ("uv/pyproject.toml", UV % ', "evil[x]>=1"', ["evil"]),
        ("uv/pyproject.toml", "[tool.poetry.dependencies]\nsix = '*'\nevil = '*'", ["evil"]),
        ("uv/Pipfile", "[packages]\nsix = '*'\nEvil = '*'", ["evil"]),
        ("uv/requirements.in", "six>=1\n# old\nevil  # new\n./folder\n", ["evil"]),
        ("npm/package.json", NPM % "", []),
        ("npm/package.json", NPM % ', "evil": "1"', ["evil"]),
        ("npm/package.json", NPM % ', "lodash": "npm:evil@4"', ["evil"]),
        ("npm/package.json", NPM % ', "evil": "file:./evil.tgz"', ["evil"]),
        ("npm/package.json", NPM % ', "evil": "file:evil.TGZ "', ["evil"]),
        ("npm/packages/a/package.json", '{"dependencies": {"ms": "2", "evil": "1"}}', ["evil"]),
        ("yarn/package.json", NPM % "", []),
        # The lock files below are up to date. Trivy leaves these packages out.
        ("uvmember/m/pyproject.toml", '[project]\ndependencies = ["idna"]', ["idna"]),
        ("poetry2/pyproject.toml", '[project.optional-dependencies]\nx = ["idna"]', ["idna"]),
        ("pnpm/package.json", NPM % "", ["fsevents"]),
        ("cargo/Cargo.toml", CARGO, ["itoa"]),
    ],
)
def test_a_lock_file_answers_only_for_what_trivy_saw_in_it(
    tmp_path: Path, name: str, text: str, missing: list[str]
) -> None:
    report = (Path(__file__).parent / "fixtures" / "trivy-lock-files.json").read_text("utf-8")
    parsed = TrivyParser().parse(report, 0)
    _write(tmp_path, name, text)
    found = compare_dependencies(
        take_inventory(str(tmp_path)), parsed.files_read or {}, parsed.packages
    )
    assert found.missing == ({name: missing} if missing else {})
    assert found.unread == ([name] if missing else [])


@pytest.mark.parametrize(
    ("name", "text", "names"),
    [
        ("A.csproj", """<PackageReference Condition="'$(X)' > '1'" Include='A.b' />""", ("a.b",)),
        ("A.csproj", '<PackageReference\n  Version="1"\n  Include = "B;C ;$(D)"/>', ("b", "c")),
        ("A.csproj", '<PackageReference Include="B"/><!-- <PackageReference Include="C"/> -->',
         ("b",)),
        ("A.csproj", '<![CDATA[<!--]]><PackageReference Include="B"/>', ("b",)),
        ("A.csproj", '<?a <!-- ?><PackageReference Include="B"/>', ("b",)),
        ("A.csproj", '<!DOCTYPE a [<!ENTITY b "<!--">]><PackageReference Include="B"/>', ("b",)),
        ("A.csproj", '<?xml version="1.0"?><PackageReference Include="B"/>'
         '<!-- <PackageReference Include="C"/> -->', ("b",)),
        ("A.csproj", '<!-- <PackageReference Include="C"/> -->', ()),
        ("A.csproj", '<PackageReference Update="B" NotInclude="C"/>', ()),
        ("composer.json", '{"require": {"php": "8", "A/b": "1", "psr/log-implementation": "1"}}',
         ("a/b",)),
        ("requirements.in", "a[x] >=1\nb (>1)\nc @ https://x/c.whl\nhttps://x/d.whl\ne/f.whl",
         ("a", "b", "c")),
        ("setup.py", "install_requires=['a']", ()),
    ],
)
def test_names_that_can_be_told(
    tmp_path: Path, name: str, text: str, names: tuple[str, ...]
) -> None:
    _write(tmp_path, name, text)
    (file,) = take_inventory(str(tmp_path)).dependency_files
    assert file.names == names
