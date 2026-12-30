"""A scanner with old data finds nothing new, and says so nowhere in its report."""

import hashlib
import json
import zipfile
from datetime import UTC, datetime, timedelta

import pytest

from tests.redteam.conftest import Gate

DATABASE = "raw/trivy-database.json"


def data_from(gate: Gate, days_ago: int) -> str:
    made = (datetime.now(UTC) - timedelta(days=days_ago)).isoformat()
    answer = {"Version": "0.69.3", "VulnerabilityDB": {"Version": 2, "UpdatedAt": made}}
    (gate.tools / "trivy.version").write_text(json.dumps(answer))
    return made[:10]


@pytest.fixture()
def project(gate: Gate) -> Gate:
    gate.configure("trivy", policy={"max_database_age_days": 7})
    return gate


def test_old_data_blocks(project: Gate) -> None:
    day = data_from(project, days_ago=8)
    outcome = project.scan()
    assert outcome.blocked and not outcome.crashed
    assert "stale-vulnerability-data" in outcome.output and day in outcome.output
    assert project.run("verify", str(outcome.bundle)).returncode == 3  # sound, but unsigned


@pytest.mark.parametrize("answer", ["", "1.0.0", '{"Version": "0.69.3"}', "[]", "[" * 100_000])
def test_data_of_unknown_age_blocks(project: Gate, answer: str) -> None:
    (project.tools / "trivy.version").write_text(answer)
    outcome = project.scan()
    assert outcome.blocked and not outcome.crashed


def test_fresh_data_passes_and_its_date_is_on_the_record(project: Gate) -> None:
    day = data_from(project, days_ago=6)
    outcome = project.scan()
    assert not outcome.blocked, outcome.output
    (record,) = outcome.pdrs().values()
    assert record["database_date"].startswith(day)
    assert f"vulnerability data of {day}" in record["notes"]


def test_without_a_limit_old_data_is_only_noted(gate: Gate) -> None:
    gate.configure("trivy")
    day = data_from(gate, days_ago=900)
    outcome = gate.scan()
    assert not outcome.blocked
    assert day in outcome.output


def test_verify_notices_a_changed_or_missing_date(project: Gate) -> None:
    """A careful forger makes every hash right again. An unsigned bundle still has to add up."""
    data_from(project, days_ago=0)
    outcome = project.scan()
    for changed in (b"{}", None):
        files = outcome.files() | {DATABASE: changed}
        if changed is None:
            del files[DATABASE]
        manifest = json.loads(files["manifest.json"])
        manifest["files"] = {
            name: hashlib.sha256(files[name]).hexdigest()
            for name in manifest["files"]
            if name in files
        }
        files["manifest.json"] = json.dumps(manifest).encode()
        forged = project.root / "forged.zip"
        with zipfile.ZipFile(forged, "w") as zf:
            for name, content in files.items():
                zf.writestr(name, content)
        done = project.run("verify", str(forged))
        assert done.returncode == 1, done.stdout + done.stderr
        assert "database" in done.stderr


def test_a_file_in_the_scanned_code_cannot_claim_fresh_data(project: Gate) -> None:
    data_from(project, days_ago=0)
    fresh = (project.tools / "trivy.version").read_text()
    data_from(project, days_ago=30)
    (project.project / "raw").mkdir()
    (project.project / DATABASE).write_text(fresh)
    assert project.scan().blocked
