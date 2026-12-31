"""Can a release get through because nobody looked? The scanners here all report success."""

import json

import pytest

from tests.redteam.conftest import CLEAN, Gate

PYPROJECT = '[project]\nname = "a"\nversion = "1"\ndependencies = ["badlib"]\n'


def trivy_read(*files: tuple[str, str]) -> dict:
    packages = [{"Name": "badlib", "Version": "2.0"}]
    results = [
        {"Target": path, "Class": "lang-pkgs", "Type": kind, "Packages": packages}
        for path, kind in files
    ]
    return {**CLEAN["trivy"], "Results": results}


@pytest.fixture()
def project(gate: Gate) -> Gate:
    gate.configure("trivy")
    (gate.project / "pyproject.toml").write_text(PYPROJECT)
    return gate


@pytest.mark.parametrize(
    "read",
    [
        (),
        (("other/uv.lock", "uv"),),  # a lock file somewhere else
        (("package-lock.json", "npm"),),  # of another ecosystem
    ],
)
def test_dependencies_nobody_read_block(project: Gate, read: tuple) -> None:
    project.tool("trivy", trivy_read(*read))
    outcome = project.scan()
    assert outcome.blocked and not outcome.crashed
    assert "pyproject.toml" in outcome.output


def test_a_lock_file_that_was_read_passes(project: Gate) -> None:
    project.tool("trivy", trivy_read(("uv.lock", "uv")))
    assert not project.scan().blocked


def test_a_lock_file_that_is_there_but_was_not_read_does_not_help(project: Gate) -> None:
    (project.project / "uv.lock").write_text("version = 1\n")
    project.tool("trivy", trivy_read())
    assert project.scan().blocked


def test_a_lock_file_does_not_answer_for_what_it_does_not_have(project: Gate) -> None:
    """Added to pyproject.toml, not to uv.lock: `pip install .` gets it, nobody looked it up."""
    project.tool("trivy", trivy_read(("uv.lock", "uv")))
    changed = PYPROJECT.replace('["badlib"]', '["Bad_Lib2>=1", "badlib"]')
    (project.project / "pyproject.toml").write_text(changed)
    outcome = project.scan()
    assert outcome.blocked and not outcome.crashed
    (record,) = outcome.pdrs().values()
    assert any("bad-lib2" in note for note in record["notes"])
    assert project.run("verify", str(outcome.bundle)).returncode == 3  # sound, but unsigned


def test_an_unpinned_line_blocks_although_trivy_lists_the_file(gate: Gate) -> None:
    gate.configure("trivy")
    (gate.project / "requirements.txt").write_text("requests==2.32.0\nbadlib\n")
    assert gate.scan().blocked
    (gate.project / "requirements.txt").write_text("requests==2.32.0\nbadlib==1.0\n")
    assert not gate.scan().blocked


def test_the_project_cannot_supply_its_own_inventory(project: Gate) -> None:
    empty = {"kind": "folder", "dependency_files": [], "source_files": {}, "skipped": []}
    for folder in (project.project, project.project / "raw"):
        folder.mkdir(exist_ok=True)
        (folder / "inventory.json").write_text(json.dumps(empty))
    project.tool("trivy", trivy_read())
    outcome = project.scan()
    assert outcome.blocked
    recorded = json.loads(outcome.files()["raw/inventory.json"])
    assert [f["path"] for f in recorded["dependency_files"]] == ["pyproject.toml"]


def test_verify_repeats_the_decision_and_checks_the_inventory(project: Gate) -> None:
    project.tool("trivy", trivy_read())
    outcome = project.scan()
    bundle = str(outcome.bundle)
    assert project.run("verify", bundle, "--target", ".").returncode == 3  # sound, but unsigned
    (project.project / "pyproject.toml").write_text("")
    assert project.run("verify", bundle, "--target", ".").returncode == 1


@pytest.mark.parametrize("folder", ["dev", "proc", "sys"])
def test_a_folder_that_trivy_never_enters_blocks(gate: Gate, folder: str) -> None:
    """Seen with trivy 0.69.3: a GitHub token in dev/a.py is not reported, one in sub/dev/a.py is.
    No option changes that."""
    gate.configure("trivy")
    (gate.project / "sub" / folder).mkdir(parents=True)
    (gate.project / "sub" / folder / "a.py").write_text("x = 1\n")
    (gate.project / folder / "deeper").mkdir(parents=True)
    assert not gate.scan().blocked
    (gate.project / folder / "deeper" / "a.py").write_text("token = 'ghp_...'\n")
    outcome = gate.scan()
    assert outcome.blocked and not outcome.crashed
    assert f"unscanned-folder in {folder}" in outcome.output
    risk = {"id": "unscanned-folder", "package": folder, "reason": "r", "approver": "Jane"}
    gate.configure("trivy", policy={"accepted_risks": [{**risk, "expires": "2999-01-01"}]})
    assert not gate.scan().blocked


@pytest.mark.parametrize("name", ["lib/log4j-core-2.14.1.jar", "App.WAR", "wheels/x-1-any.whl"])
def test_a_committed_package_that_nobody_opened_blocks(gate: Gate, name: str) -> None:
    """`trivy fs` does not open these, and says nothing about them."""
    gate.configure("trivy")
    (gate.project / name).parent.mkdir(exist_ok=True)
    (gate.project / name).write_bytes(b"PK\x03\x04")
    outcome = gate.scan()
    assert outcome.blocked and not outcome.crashed
    assert f"unscanned-dependencies in {name}" in outcome.output


def test_a_code_scanner_that_read_no_file_blocks(gate: Gate) -> None:
    gate.configure("semgrep")
    gate.tool("semgrep", {**CLEAN["semgrep"], "paths": {"scanned": []}})
    outcome = gate.scan()
    assert outcome.blocked and not outcome.crashed
    assert "unscanned-source" in outcome.output
    assert gate.run("verify", str(outcome.bundle)).returncode == 3  # sound, but unsigned


def test_code_in_a_language_without_rules_is_on_the_record(gate: Gate) -> None:
    gate.configure("semgrep")
    (gate.project / "App.java").write_text("class App {}\n")
    outcome = gate.scan()
    assert not outcome.blocked
    (record,) = outcome.pdrs().values()
    assert "not checked by any rule: 1 .java" in record["notes"]


def test_code_hidden_behind_a_byte_order_mark_blocks(gate: Gate) -> None:
    """Seen with semgrep 1.157.0 and 1.190.0: eval(x) right after the mark is not reported, and
    neither is an error. Python runs it."""
    gate.configure("semgrep")
    (gate.project / "app.py").write_bytes(b"\xef\xbb\xbfeval(x)\n")
    outcome = gate.scan()
    assert outcome.blocked and not outcome.crashed
    assert "byte-order-mark in app.py" in outcome.output
    bundle = str(outcome.bundle)
    assert gate.run("verify", bundle, "--target", ".").returncode == 3  # sound, but unsigned
    risk = {"id": "byte-order-mark", "package": "app.py", "reason": "r", "approver": "Jane"}
    gate.configure("semgrep", policy={"accepted_risks": [{**risk, "expires": "2999-01-01"}]})
    assert not gate.scan().blocked
    gate.configure("semgrep")
    (gate.project / "app.py").write_bytes(b"eval(x)\n")
    assert not gate.scan().blocked  # the fake scanner finds nothing, and now nothing is hidden


def test_a_key_hidden_by_utf_16_blocks(gate: Gate) -> None:
    """Seen with trivy 0.69.3 and 0.77.0, and files that PowerShell 5.1 wrote with ">" and ">>":
    it takes them for binary files, or reads past the key, and reports nothing."""
    gate.configure("trivy")
    env = gate.project / ".env"
    env.write_bytes(b"# settings\n" + "TOKEN=secret\r\n".encode("utf-16-le"))
    outcome = gate.scan()
    assert outcome.blocked and not outcome.crashed
    assert "utf-16-text in .env" in outcome.output
    verified = gate.run("verify", str(outcome.bundle), "--target", ".")
    assert verified.returncode == 3  # sound, but unsigned
    risk = {"id": "utf-16-text", "package": ".env", "reason": "r", "approver": "Jane"}
    gate.configure("trivy", policy={"accepted_risks": [{**risk, "expires": "2999-01-01"}]})
    assert not gate.scan().blocked
    gate.configure("trivy")
    env.write_text("TOKEN=\n", encoding="utf-8")
    assert not gate.scan().blocked
