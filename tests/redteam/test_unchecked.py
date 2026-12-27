"""Can a release get through because nobody looked? The scanners here all report success."""

import json

import pytest

from tests.redteam.conftest import CLEAN, Gate

PYPROJECT = '[project]\nname = "a"\nversion = "1"\ndependencies = ["badlib"]\n'


def trivy_read(*files: tuple[str, str]) -> dict:
    results = [{"Target": path, "Class": "lang-pkgs", "Type": kind} for path, kind in files]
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
