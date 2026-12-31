"""The workflow is part of the gate: what can a pull request, or a bad download, change?"""

import re
from pathlib import Path

from ruamel.yaml import YAML

from sentinel.models.statement import STATEMENT_TYPE
from tests.redteam.conftest import REPO

WORKFLOWS = sorted((REPO / ".github" / "workflows").glob("*.y*ml"))
ACTIONS = sorted((REPO / ".github" / "actions").glob("*/action.y*ml"))


SCANS = re.compile(r"\bsentinel\b.*\bscan\b")


def load(path: Path) -> dict:
    loaded = YAML(typ="safe").load(path)
    for job in loaded.get("jobs", {}).values():
        job.setdefault("steps", [])  # a job that calls another workflow has none
    return loaded


def on_pull_request(workflow: dict) -> bool:
    return any(str(event).startswith("pull_request") for event in workflow.get("on") or {})


def jobs() -> list[tuple[str, dict, dict]]:
    return [
        (name, job, workflow)
        for path in WORKFLOWS
        for workflow in [load(path)]
        for name, job in workflow["jobs"].items()
    ]


def all_steps() -> list[tuple[str, dict]]:
    """Steps of every job, and of the repository's own actions, which jobs run too."""
    in_jobs = [(name, step) for name, job, _ in jobs() for step in job["steps"]]
    return in_jobs + [(p.parent.name, step) for p in ACTIONS for step in load(p)["runs"]["steps"]]


def scan_jobs() -> list[tuple[str, dict, dict]]:
    found = [j for j in jobs() if any(SCANS.search(runs(s)) for s in j[1]["steps"])]
    assert found, "no job runs `sentinel scan`"
    return found


def runs(step: dict) -> str:
    return re.sub(r"\\\n\s*", " ", str(step.get("run", "")))


def test_pull_request_code_never_runs_beside_a_signing_token() -> None:
    """With id-token: write, code from a branch can sign its own bundle as this workflow."""
    for name, job, workflow in jobs():
        permissions = job.get("permissions", workflow.get("permissions") or {})
        can_sign = permissions == "write-all" or (
            isinstance(permissions, dict) and permissions.get("id-token") == "write"
        )
        condition = str(job.get("if", ""))
        kept_from_prs = "github.event_name" in condition and (
            "== 'push'" in condition or "!= 'pull_request'" in condition
        )
        assert not (can_sign and on_pull_request(workflow)) or kept_from_prs, name


def test_the_gate_is_not_installed_from_the_pull_request() -> None:
    for name, job, workflow in scan_jobs():
        if not on_pull_request(workflow):
            continue
        checkouts = [s for s in job["steps"] if "actions/checkout" in s.get("uses", "")]
        assert any("base" in str(s.get("with", {}).get("ref", "")) for s in checkouts), (
            f"{name} never checks out the base branch"
        )


def test_author_cannot_pick_the_base_branch_that_supplies_the_policy() -> None:
    """Aim a PR at your own branch with a lax policy, get a green check, then retarget it to main.

    GitHub keeps the check on the commit, and retargeting only sends an `edited` event.
    """
    for path in WORKFLOWS:
        workflow = load(path)
        steps = [step for job in workflow["jobs"].values() for step in job["steps"]]
        if not any(SCANS.search(runs(step)) for step in steps):
            continue
        trigger = (workflow.get("on") or {}).get("pull_request", False)
        if trigger is False:
            continue
        trigger = trigger or {}
        assert "branches" in trigger or "edited" in trigger.get("types", []), path.name


def test_uploaded_bundle_cannot_be_a_file_the_branch_committed() -> None:
    """If the scan dies early, `evidence.zip` in the checkout would be uploaded as evidence."""
    for name, job, _ in scan_jobs():
        uploads = [s for s in job["steps"] if "upload-artifact" in s.get("uses", "")]
        for step in uploads:
            path = str(step["with"]["path"])
            outside = "runner.temp" in path or "RUNNER_TEMP" in path or path.startswith("/")
            removed = any(re.search(r"rm -r?f\b.*evidence", runs(s)) for s in job["steps"])
            assert outside or removed, f"{name} uploads {path} from the checkout"


def test_downloaded_tools_are_checked_before_use() -> None:
    for name, step in all_steps():
        script = runs(step)
        if re.search(r"\b(curl|wget)\b", script):
            assert re.search(r"sha256sum\b.*(-c|--check)", script), (
                f"{name}: '{step.get('name')}' installs a download without a checksum"
            )


def test_packages_are_checked_before_use() -> None:
    """One new version of any of 160 packages would otherwise run beside the signing token.

    Building a package from source counts too: pip fetches the build tools by itself.
    """
    steps = [(name, step) for name, job, _ in scan_jobs() for step in job["steps"]]
    steps += [(p.parent.name, step) for p in ACTIONS for step in load(p)["runs"]["steps"]]
    installs = [
        (name, line)
        for name, step in steps
        for line in runs(step).splitlines()
        if re.search(r"\bpip\"? install\b", line)
    ]
    assert len(installs) == 6
    for name, line in installs:
        hashed = "--require-hashes" in line
        own = "--no-deps" in line and "--no-build-isolation" in line
        assert hashed or own, f"{name}: {line}"


def test_actions_are_pinned_to_a_commit() -> None:
    for name, step in all_steps():
        uses = step.get("uses", "")
        assert not uses or uses.startswith("./") or re.search(r"@[0-9a-f]{40}$", uses), (
            f"{name}: {uses}"
        )
    assert all(job.get("uses", "./").startswith("./") for _, job, _ in jobs())


def test_gate_step_fails_on_anything_but_success() -> None:
    """`== 'failure'` lets a skipped or cancelled scan through."""
    for _, job, _ in scan_jobs():
        for step in job["steps"]:
            condition = str(step.get("if", ""))
            if ".outcome" in condition:
                assert "!= 'success'" in condition


def test_a_token_that_can_write_runs_nothing_from_the_repository() -> None:
    """It could replace the evidence of earlier releases, or push to a branch."""
    for name, job, workflow in jobs():
        permissions = job.get("permissions", workflow.get("permissions") or {})
        assert isinstance(permissions, dict), f"{name} has {permissions}"
        if permissions.get("contents") != "write":
            continue
        assert "id-token" not in permissions, f"{name} can sign as well"
        for step in job["steps"]:
            uses = step.get("uses", "")
            assert not uses.startswith("./") and "actions/checkout" not in uses, name
            assert not re.search(r"\bsentinel [a-z]|\b(pip|python)\b", runs(step)), name


def publishers() -> list[tuple[str, dict, dict]]:
    found = [
        (name, job, workflow)
        for name, job, workflow in jobs()
        if (job.get("permissions", workflow.get("permissions")) or {}).get("packages") == "write"
    ]
    assert found, "no job publishes an image"
    return found


def needed(job: dict) -> list[str]:
    needs = job.get("needs", [])
    return [needs] if isinstance(needs, str) else needs


def test_an_image_is_only_published_if_the_gate_let_its_code_through() -> None:
    for name, job, workflow in publishers():
        assert list(workflow["on"]) == ["push"], name
        assert workflow["on"]["push"] == {"branches": ["main"]}, name
        before, waiting = {}, [job]
        while waiting:
            later = waiting.pop()
            for earlier in needed(later):
                assert "if" not in later, f"{name} may run although an earlier job failed"
                before[earlier] = workflow["jobs"][earlier]
                waiting.append(before[earlier])
        gates = [j for j in before.values() if any(SCANS.search(runs(s)) for s in j["steps"])]
        assert gates, f"{name} does not wait for a scan"


def test_what_can_publish_an_image_does_not_run_it_or_the_repository() -> None:
    """The image installs 160 packages. One bad one could sign and publish what it likes."""
    for name, job, _ in publishers():
        for step in job["steps"]:
            uses = step.get("uses", "")
            assert not uses.startswith("./") and "actions/checkout" not in uses, name
            assert not re.search(r"\bdocker (run|build|compose|exec)\b|\bpip\b", runs(step)), name


def test_what_builds_the_image_can_neither_sign_nor_publish() -> None:
    builders = [j for j in jobs() if any("docker build" in runs(s) for s in j[1]["steps"])]
    assert builders
    for name, job, _ in builders:
        assert job.get("permissions") == {"contents": "read"}, name


def test_an_image_is_signed_by_digest_and_checked_before_it_becomes_the_latest() -> None:
    commands = [runs(s) for _, job, _ in publishers() for s in job["steps"]]
    scripts = [c for c in commands if "docker push" in c]
    assert scripts
    for script in scripts:
        order = [
            r'cosign sign --yes "\$digest"',
            r'cosign attest --yes --type "\$STATEMENT_TYPE" .*"\$digest"',
            r'cosign verify "\$digest" --certificate-identity',
            r'cosign verify-attestation "\$digest" .*--certificate-identity',
            ":latest",
        ]
        found = [re.search(pattern, script) for pattern in order]
        assert all(found), order[found.index(None)]
        places = [match.start() for match in found if match]
        assert places == sorted(places)


def test_the_statement_about_an_image_comes_from_the_job_that_judged_its_code() -> None:
    """The job that builds the image runs 160 packages, and could replace any artifact."""
    for _, job, workflow in publishers():
        (step,) = [s for s in job["steps"] if "cosign attest" in runs(s)]
        assert step["env"]["STATEMENT_TYPE"] == STATEMENT_TYPE
        assert "$STATEMENT" in runs(step).split("cosign attest")[0]
        source = re.fullmatch(
            r"\$\{\{ needs\.([\w-]+)\.outputs\.(\w+) \}\}", step["env"]["STATEMENT"]
        )
        assert source
        judge = workflow["jobs"][source[1]]
        made_by = re.fullmatch(
            r"\$\{\{ steps\.(\w+)\.outputs\.(\w+) \}\}", judge["outputs"][source[2]]
        )
        assert made_by
        steps = judge["steps"]
        (made,) = [n for n, s in enumerate(steps) if s.get("id") == made_by[1]]
        assert "sentinel statement" in runs(steps[made])
        assert '--commit "$GITHUB_SHA"' in runs(steps[made])
        # Without a condition, GitHub skips a step if one before it failed: here, the gate
        assert "if" not in steps[made] and "continue-on-error" not in steps[made]
        assert any("exit 1" in runs(s) and ".outcome" in str(s.get("if")) for s in steps[:made])


def test_every_signed_bundle_is_kept_even_if_the_gate_said_fail() -> None:
    """Workflow artifacts are gone after 90 days. What was blocked, and why, is evidence too."""
    for name, job, workflow in jobs():
        steps = job["steps"]
        if on_pull_request(workflow) or not any(SCANS.search(runs(s)) for s in steps):
            continue
        keepers = [
            other
            for _, other, where in jobs()
            if where == workflow
            and name in str(other.get("needs", ""))
            and any("gh release create" in runs(s) for s in other["steps"])
        ]
        assert keepers, name
        # Without a condition, GitHub skips a job if the one it needs failed
        assert all("!cancelled()" in str(job.get("if")) for job in keepers)


def test_what_can_log_in_to_aws_runs_nothing_from_the_repository() -> None:
    """It could sign as this workflow, or fill the evidence store with bundles that nobody can
    delete."""
    found = [
        (name, job, workflow)
        for name, job, workflow in jobs()
        if any("aws-actions/" in s.get("uses", "") for s in job["steps"])
    ]
    assert found
    for name, job, workflow in found:
        assert not on_pull_request(workflow), name
        can_write = [what for what, access in job["permissions"].items() if access == "write"]
        assert can_write == ["id-token"], name
        for step in job["steps"]:
            uses = step.get("uses", "")
            assert not uses.startswith("./") and "actions/checkout" not in uses, name
            assert not re.search(
                r"\bsentinel [a-z]|\b(pip|python|docker (run|build|compose|exec))\b", runs(step)
            ), name


def test_a_blocked_release_goes_to_the_evidence_store_too() -> None:
    (job,) = [
        job
        for _, job, _ in jobs()
        if any("aws s3api put-object" in runs(s) for s in job["steps"])
    ]
    assert needed(job) == ["signed-scan"]
    # Without the first part, GitHub skips a job if the one it needs failed
    assert job["if"] == "${{ !cancelled() && vars.EVIDENCE_BUCKET != '' }}"


def test_the_signed_bundle_is_checked_against_the_code_and_the_clock() -> None:
    """Otherwise a genuine bundle would do that is about other code, or that is old."""
    commands = [runs(s) for _, job, _ in jobs() for s in job["steps"]]
    verifying = [c for c in commands if re.search(r"\bsentinel\b.*\bverify\b", c)]
    assert verifying
    for command in verifying:
        assert "--target" in command and "--max-age" in command


UNTRUSTED = re.compile(
    r"\$\{\{[^}]*(github\.head_ref|head\.ref|head\.label|\.title|\.body|\.message|\.name|\.email)"
)


def test_no_branch_controlled_text_is_pasted_into_a_script() -> None:
    """Passes on the base version; kept so that it stays true."""
    for name, step in all_steps():
        assert not UNTRUSTED.search(runs(step)), name


def test_no_privileged_pull_request_trigger() -> None:
    """Passes on the base version; pull_request_target would hand secrets to branch code."""
    assert not any("pull_request_target" in (load(p).get("on") or {}) for p in WORKFLOWS)


def test_every_file_has_a_code_owner() -> None:
    """A pull request can edit the workflow that judges it; only a required review stops that.

    The last matching line wins, and a line without an owner removes the review.
    """
    text = (REPO / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    lines = [line.split("#")[0].split() for line in text.splitlines()]
    entries = [line for line in lines if line]
    assert entries and entries[0][0] == "*"
    assert all(len(entry) > 1 for entry in entries), "a line without an owner"
