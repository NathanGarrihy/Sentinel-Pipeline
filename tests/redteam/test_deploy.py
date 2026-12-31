"""The last step before production: can something start that was not admitted?

These tests run the scripts of deploy.yml themselves, with stand-ins for what they call.
"""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.redteam.conftest import REPO
from tests.redteam.test_workflow import load, needed, runs

DEPLOY = load(REPO / ".github" / "workflows" / "deploy.yml")
EVIDENCE = load(REPO / ".github" / "workflows" / "evidence.yml")
STARTS = 'smoke-test-demo.sh "$IMAGE"'
DEMO = f"ghcr.io/octo-org/octo-repo/demo@sha256:{'a1' * 32}"

# Writes down how it was called, then does what the test wants
STAND_IN = """#!{python} -I
import json, sys
args = sys.argv[1:]
with open({log!r}, "a") as log: log.write(json.dumps(args) + "\\n")
{does}
"""


def step(job: str, name: str) -> dict:
    (found,) = [s for s in DEPLOY["jobs"][job]["steps"] if s.get("name") == name]
    return found


class Runner:
    """A folder with the repository's demo/ in it, and tools that only pretend."""

    def __init__(self, root: Path) -> None:
        self.root, self.tools = root / "work", root / "tools"
        self.tools.mkdir()
        (self.root / "demo").mkdir(parents=True)
        dockerfile = (REPO / "demo" / "Dockerfile").read_text(encoding="utf-8")
        (self.root / "demo" / "Dockerfile").write_text(dockerfile)

    def tool(self, name: str, does: str = "") -> None:
        path = self.tools / name
        log = str(self.tools / f"{name}.calls")
        path.write_text(STAND_IN.format(python=sys.executable, log=log, does=does))
        path.chmod(0o755)

    def calls(self, name: str) -> list[list[str]]:
        log = self.tools / f"{name}.calls"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def run(self, found: dict, **env: str) -> subprocess.CompletedProcess[str]:
        assert "shell" not in found and "${{" not in found["run"]
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-c", found["run"]],
            cwd=self.root,
            env={"PATH": f"{self.tools}:{os.environ['PATH']}", **env},
            capture_output=True,
            text=True,
        )


@pytest.fixture()
def runner(tmp_path: Path) -> Runner:
    return Runner(tmp_path)


def admit(runner: Runner, lets_in: str) -> subprocess.CompletedProcess[str]:
    """Run the step "Admit" with a gate that lets in each `image` for which `lets_in` is true."""
    runner.tool(
        "sentinel", f"image = args[args.index('admit') + 1]; sys.exit(0 if {lets_in} else 1)"
    )
    return runner.run(
        step("deploy", "Admit"),
        IMAGE=DEMO,
        IDENTITY="who",
        ISSUER="issuer",
        GH_TOKEN="x",
        GITHUB_ACTOR="x",
        GITHUB_STEP_SUMMARY=str(runner.root / "summary"),
    )


@pytest.mark.parametrize(
    ("lets_in", "goes_on"),
    [
        ("'demo@' in image", True),
        ("False", False),
        ("True", False),  # a gate that says yes to everything
        ("'demo@' not in image", False),
    ],
)
def test_the_demo_only_starts_if_the_gate_lets_it_in_and_can_say_no(
    runner: Runner, lets_in: str, goes_on: bool
) -> None:
    runner.tool("docker")
    done = admit(runner, lets_in)
    assert (done.returncode == 0) is goes_on, done.stderr
    if goes_on:
        stranger, demo = runner.calls("sentinel")
        assert demo[demo.index("admit") + 1] == DEMO
        # Judged alike, down to the last option
        assert [a for a in demo if a != DEMO] == [a for a in stranger if "@sha256:" not in a]
        assert demo[: demo.index("admit")] == ["--policy-from", "."]
        wanted = {"--identity": "who", "--issuer": "issuer", "--max-age": "7"}
        assert {o: demo[demo.index(o) + 1] for o in wanted} == wanted


def test_to_refuse_an_image_that_is_not_there_proves_nothing(runner: Runner) -> None:
    runner.tool("docker", "sys.exit(args[0] == 'manifest')")
    assert admit(runner, "'demo@' in image").returncode != 0
    assert not runner.calls("sentinel")


def test_nothing_starts_before_it_is_admitted() -> None:
    job = DEPLOY["jobs"]["deploy"]
    names = [s.get("name") for s in job["steps"]]
    starting = [s for s in job["steps"] if "docker run" in runs(s) or STARTS in runs(s)]
    assert [s["name"] for s in starting] == ["Deploy"]
    assert names.index("Admit") == names.index("Deploy") - 1
    for name in ("Admit", "Deploy"):
        # Without a condition, GitHub skips a step if one before it failed
        found = step("deploy", name)
        assert not {"if", "continue-on-error"} & found.keys(), name
        assert "IMAGE" not in found.get("env", {}), "not the image that was admitted"
    assert "continue-on-error" not in job


def test_who_must_have_signed_is_the_workflow_on_main() -> None:
    this_repository = "https://github.com/${{ github.repository }}"
    on_main = "/.github/workflows/evidence.yml@refs/heads/main"
    assert DEPLOY["env"]["IDENTITY"] == this_repository + on_main
    for job in DEPLOY["jobs"].values():
        assert not {"IDENTITY", "ISSUER"} & job.get("env", {}).keys()
        assert not any({"IDENTITY", "ISSUER"} & s.get("env", {}).keys() for s in job["steps"])


def test_what_starts_the_image_can_neither_sign_nor_log_in() -> None:
    assert DEPLOY["permissions"] == {}
    assert DEPLOY["jobs"]["deploy"]["permissions"] == {"contents": "read", "packages": "read"}


def test_another_branch_cannot_bring_its_own_policy() -> None:
    """Whoever starts the workflow by hand can choose a branch."""
    assert DEPLOY["jobs"]["evidence"]["if"] == "github.ref == 'refs/heads/main'"
    assert needed(DEPLOY["jobs"]["deploy"]) == ["evidence"]
    assert "if" not in DEPLOY["jobs"]["deploy"]


def test_only_an_image_whose_evidence_is_kept_is_deployed() -> None:
    (job,) = [j for j in EVIDENCE["jobs"].values() if "uses" in j]
    assert job["uses"] == "./.github/workflows/deploy.yml"
    assert set(needed(job)) == {"publish-image", "archive", "store"}
    # "store" may be skipped, but nothing before may have failed
    assert job["if"] == "${{ !cancelled() && !failure() }}"


@pytest.mark.parametrize(
    ("tags", "found"),
    [
        (["right"], True),
        (["wrong", "right"], True),
        (["wrong", "also-wrong"], False),
        ([], False),
        (None, False),
    ],
)
def test_the_evidence_is_the_one_that_the_image_names(
    runner: Runner, tags: list[str] | None, found: bool
) -> None:
    runner.tool(
        "gh",
        f"""tags = {tags!r}
if args[0] == "api": sys.exit("no connection") if tags is None else print(*tags, sep="\\n")
else: open("evidence.zip", "w").write(args[2])""",
    )
    done = runner.run(
        step("evidence", "Fetch it from the releases"),
        COMMIT="0123456789abcdef0123456789abcdef01234567",
        SHA256=hashlib.sha256(b"right").hexdigest(),
        GH_REPO="octo-org/octo-repo",
        GH_TOKEN="x",
    )
    assert (done.returncode == 0) is found, done.stderr
    if found:
        assert (runner.root / "evidence.zip").read_text() == "right"
        address = "repos/octo-org/octo-repo/git/matching-refs/tags/evidence-0123456789ab-"
        assert runner.calls("gh")[0][:2] == ["api", address]
