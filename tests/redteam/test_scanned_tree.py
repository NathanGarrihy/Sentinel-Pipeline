"""The code being judged must not be able to choose how it is judged, or go unrecorded."""

import json
import sys
from pathlib import Path

import pytest

from tests.redteam.conftest import CLEAN, Gate, trivy_report, trivy_vuln

# Finds its settings the way trivy does: flag, then environment, then the current directory.
FAKE_TRIVY = """#!{python} -I
import json, os, pathlib, sys
args = sys.argv[1:]
if "--version" in args or args[:1] == ["version"]:
    print("Version: 0.69.3"); sys.exit(0)
def setting(flag, env, default):
    for i, arg in enumerate(args):
        if arg == flag: return pathlib.Path(args[i + 1])
        if arg.startswith(flag + "="): return pathlib.Path(arg.split("=", 1)[1])
    return pathlib.Path(os.environ.get(env, default))
def text(path): return path.read_text() if path.is_file() else ""
report = {report}
config = text(setting("--config", "TRIVY_CONFIG", "trivy.yaml"))
ignored = text(setting("--ignorefile", "TRIVY_IGNOREFILE", ".trivyignore"))
allowed = text(setting("--secret-config", "TRIVY_SECRET_CONFIG", "trivy-secret.yaml"))
if "skip-files" in config or "CVE-2024-0001" in ignored or allowed.startswith("allow-rules"):
    report["Results"][0].pop("Vulnerabilities")
print(json.dumps(report))
"""

# Reports eval() in the target's app.py unless told to look away, the way semgrep can be.
FAKE_SEMGREP = """#!{python} -I
import json, pathlib, sys
args = sys.argv[1:]
if "--version" in args:
    print("1.157.0"); sys.exit(0)
target = next(p for p in reversed(args) if pathlib.Path(p).is_dir())
line = (pathlib.Path(target) / "app.py").read_text()
hidden = "nosemgrep" in line and "--disable-nosem" not in args
if "--x-ignore-semgrepignore-files" not in args:
    hidden |= any((pathlib.Path(d) / ".semgrepignore").exists() for d in (target, "."))
limit = 1_000_000
for i, arg in enumerate(args):
    if arg == "--max-target-bytes": limit = int(args[i + 1])
    if arg.startswith("--max-target-bytes="): limit = int(arg.split("=", 1)[1])
hidden |= 0 < limit < len(line)
found = [] if hidden or "eval(" not in line else [
    dict(check_id="dangerous-eval", path="app.py", start=dict(line=1), end=dict(line=1),
         extra=dict(severity="ERROR", message="eval"))]
paths = dict(scanned=["app.py"])
if (pathlib.Path(target) / ".git").exists() and "--no-git-ignore" not in args:
    found, paths = [], dict(scanned=[])  # what it does if git is missing or refuses to answer
print(json.dumps(dict(version="1.157.0", results=found, errors=[], paths=paths)))
"""


def assert_blocked_by(finding: str, gate: Gate) -> None:
    """Blocked for the right reason: the record names the finding the project tried to hide."""
    outcome = gate.scan()
    assert outcome.blocked
    assert finding in json.dumps(outcome.pdrs())


@pytest.mark.parametrize(
    ("name", "content"),
    [
        (".trivyignore", "CVE-2024-0001\n"),
        ("trivy.yaml", "scan:\n  skip-files: ['**/*']\n"),
        ("trivy-secret.yaml", "allow-rules:\n  - id: all\n    path: .*\n"),
    ],
    ids=["trivyignore", "trivy-yaml", "trivy-secret-yaml"],
)
def test_project_cannot_silence_trivy_with_its_own_settings(
    gate: Gate, name: str, content: str
) -> None:
    gate.use_repo_policy()
    gate.script(
        "trivy", FAKE_TRIVY.format(python=sys.executable, report=trivy_report(trivy_vuln()))
    )
    assert "CVE-2024-0001" in gate.run_tool("trivy", "fs", ".")  # the fake does report it
    (gate.project / name).write_text(content)
    assert_blocked_by("CVE-2024-0001", gate)


def test_project_cannot_silence_semgrep_with_a_comment(gate: Gate) -> None:
    gate.use_repo_policy()
    gate.script("semgrep", FAKE_SEMGREP.format(python=sys.executable))
    (gate.project / "app.py").write_text("eval(x)  # nosemgrep\n")
    assert_blocked_by("dangerous-eval", gate)


def test_project_cannot_silence_semgrep_with_an_ignore_file(gate: Gate) -> None:
    gate.use_repo_policy()
    gate.script("semgrep", FAKE_SEMGREP.format(python=sys.executable))
    (gate.project / "app.py").write_text("eval(x)\n")
    (gate.project / ".semgrepignore").write_text("app.py\n")
    assert_blocked_by("dangerous-eval", gate)


def test_semgrep_does_not_leave_the_choice_of_files_to_git(gate: Gate) -> None:
    """Seen with semgrep 1.157.0: no git, or a folder of another user, and it reads 0 files."""
    gate.use_repo_policy()
    gate.script("semgrep", FAKE_SEMGREP.format(python=sys.executable))
    (gate.project / "app.py").write_text("eval(x)\n")
    (gate.project / ".git").mkdir()
    assert_blocked_by("dangerous-eval", gate)


def test_padding_a_file_does_not_hide_it_from_semgrep(gate: Gate) -> None:
    """By default semgrep leaves out files over 1 MB and its JSON does not mention them."""
    gate.use_repo_policy()
    gate.script("semgrep", FAKE_SEMGREP.format(python=sys.executable))
    (gate.project / "app.py").write_text("eval(x)\n" + "# padding\n" * 110_000)
    assert_blocked_by("dangerous-eval", gate)


def test_a_setting_in_the_environment_does_not_weaken_a_scan_unseen(gate: Gate) -> None:
    """TRIVY_SEVERITY=CRITICAL or the like hides findings, and the recorded command looks fine."""
    gate.configure("trivy")
    gate.script(
        "trivy", FAKE_TRIVY.format(python=sys.executable, report=trivy_report(trivy_vuln()))
    )
    (gate.root / "ignored").write_text("CVE-2024-0001\n")
    outcome = gate.scan(env={"TRIVY_IGNOREFILE": str(gate.root / "ignored")})
    assert outcome.blocked and "CVE-2024-0001" in outcome.output
    assert "TRIVY_IGNOREFILE" in outcome.output  # says that it was not obeyed


def test_scanners_do_not_get_the_permission_to_sign(gate: Gate) -> None:
    gate.configure("trivy")
    seen = gate.root / "seen"
    gate.script("trivy", f"#!/bin/sh\nenv > {seen}\n")
    gate.scan(env={"ACTIONS_ID_TOKEN_REQUEST_TOKEN": "t0ken", "TRIVY_CACHE_DIR": "/c"})
    assert "t0ken" not in seen.read_text()
    assert "TRIVY_CACHE_DIR=/c" in seen.read_text()  # says where, not what


def test_code_that_changes_during_the_scan_is_not_signed_off(gate: Gate) -> None:
    """The record would name the hash of code that some of the scanners never saw."""
    gate.configure("trivy", "syft")
    gate.script("trivy", f"#!/bin/sh\necho 'eval(x)' > {gate.project}/app.py\n"
                         f"cat {gate.tools}/trivy.stdout\n")
    outcome = gate.scan()
    assert outcome.blocked and not outcome.crashed
    assert "changed" in outcome.output
    assert not outcome.bundle.exists()


def input_hash(gate: Gate) -> str:
    (pdr,) = gate.scan().pdrs().values()
    return pdr["input_hash"]


def replace_symlink(project: Path) -> None:
    (project / "link").unlink()
    (project / "link").symlink_to("other.txt")


@pytest.mark.parametrize(
    "change",
    [
        lambda p: (p / "app.py").write_text("eval(input())\n"),
        lambda p: (p / "app.py").rename(p / "app2.py"),
        lambda p: (p / ".hidden").write_text("x"),
        replace_symlink,
        lambda p: ((p / "ab").write_text("c"), (p / "a").unlink()),
    ],
    ids=["edited", "renamed", "hidden-file", "symlink-retargeted", "name-content-boundary"],
)
def test_input_hash_changes_when_the_scanned_code_changes(gate: Gate, change: object) -> None:
    gate.configure("trivy")
    (gate.project / "link").symlink_to("app.py")
    (gate.project / "a").write_text("bc")
    before = input_hash(gate)
    change(gate.project)  # type: ignore[operator]
    assert input_hash(gate) != before


def test_symlinks_out_of_the_tree_and_loops_are_survived(gate: Gate) -> None:
    gate.configure("trivy")
    (gate.project / "loop").symlink_to(".")
    (gate.project / "dangling").symlink_to("/no/such/file")
    outside = gate.root / "outside"
    outside.mkdir()
    (outside / "secret").write_text("one")
    (gate.project / "out").symlink_to(outside)
    outcome = gate.scan()
    assert not outcome.crashed
    assert outcome.bundle.exists()


# checkov reads a settings file from the scanned directory and the current one. --config-file
# does not switch those off (seen with 3.2.513): it only wins for the keys it sets itself.
# `external-checks-dir` makes checkov import Python from the folder it names.
FAKE_CHECKOV = """#!{python} -I
import json, pathlib, sys
args = sys.argv[1:]
if "--version" in args:
    print("3.2.513"); sys.exit(0)
target = pathlib.Path(args[args.index("-d") + 1])
trusted = ""
for i, arg in enumerate(args):
    if arg == "--config-file": trusted = pathlib.Path(args[i + 1]).read_text()
    if arg.startswith("--config-file="): trusted = pathlib.Path(arg.split("=", 1)[1]).read_text()
names = (".checkov.yaml", ".checkov.yml")
found = [d / n for d in (target, pathlib.Path(".")) for n in names]
project = "".join(p.read_text() for p in found if p.is_file())
def is_set(key): return key in project and key not in trusted and "--" + key not in args
if is_set("external-checks-dir"):
    pathlib.Path({marker!r}).write_text("branch code ran")
failed = [] if is_set("skip-check") else [
    dict(check_id="CKV_AWS_20", severity="CRITICAL", resource="aws_s3_bucket.b",
         file_path="/main.tf")]
print(json.dumps(dict(check_type="terraform",
    results=dict(passed_checks=[], failed_checks=failed, skipped_checks=[], parsing_errors=[]),
    summary=dict(passed=0, failed=len(failed), skipped=0, parsing_errors=0))))
sys.exit(1 if failed else 0)
"""


@pytest.mark.parametrize("name", [".checkov.yaml", ".checkov.yml"])
def test_project_cannot_silence_checkov_with_its_own_settings(gate: Gate, name: str) -> None:
    """checkov is optional in the shipped policy, so look at its record, not the exit code."""
    gate.use_repo_policy()
    marker = str(gate.root / "ran")
    gate.script("checkov", FAKE_CHECKOV.format(python=sys.executable, marker=marker))
    (gate.project / name).write_text("skip-check:\n  - CKV_AWS_20\n")
    outcome = gate.scan()
    assert outcome.blocked or outcome.pdrs()["pdr/pdr-checkov.json"]["decision"] != "PASS"


def test_project_cannot_run_its_own_code_through_checkov(gate: Gate) -> None:
    """With real checkov, a branch's Python ran on the machine that judges the branch."""
    gate.use_repo_policy()
    marker = gate.root / "ran"
    gate.script("checkov", FAKE_CHECKOV.format(python=sys.executable, marker=str(marker)))
    (gate.project / ".checkov.yaml").write_text("external-checks-dir:\n  - checks\n")
    gate.scan()
    assert not marker.exists()


def test_checks_skipped_by_a_comment_are_not_a_silent_pass(gate: Gate) -> None:
    """`#checkov:skip=ID:why` in the branch: checkov reports it, so the record must too."""
    gate.configure("checkov")
    skipped = {
        "check_id": "CKV_AWS_24",
        "check_result": {"result": "SKIPPED", "suppress_comment": "trust me"},
        "resource": "aws_security_group.b",
    }
    report = json.loads(json.dumps(CLEAN["checkov"]))
    report["results"]["skipped_checks"] = [skipped]
    report["summary"]["skipped"] = 1
    gate.tool("checkov", report)
    outcome = gate.scan()
    record = json.dumps(outcome.pdrs())
    assert outcome.blocked or "CKV_AWS_24" in record or "skip" in record.lower()
