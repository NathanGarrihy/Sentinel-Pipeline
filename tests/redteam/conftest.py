"""Harness for the red-team tests: a throwaway project, fake scanners on PATH, the real CLI.

Every test asks one question: "would this release have got through?" So the tests drive
`sentinel` as a subprocess and look only at its exit code and the bundle it leaves behind.
No network and no real scanner is used.
"""

import json
import os
import shutil
import subprocess
import sys
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.redteam import fake_cosign

REPO = Path(__file__).resolve().parents[2]

CLEAN = {
    "semgrep": {
        "version": "1.157.0",
        "results": [],
        "errors": [],
        "paths": {"scanned": ["app.py"]},
    },
    "trivy": {
        "SchemaVersion": 2,
        "ArtifactName": ".",
        "ArtifactType": "filesystem",
        "Results": [{"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip"}],
    },
    "checkov": {
        "check_type": "terraform",
        "results": {
            "passed_checks": [],
            "failed_checks": [],
            "skipped_checks": [],
            "parsing_errors": [],
        },
        "summary": {"passed": 1, "failed": 0, "skipped": 0, "parsing_errors": 0},
    },
    "syft": {
        "artifacts": [
            {"name": "requests", "version": "2.32.0", "purl": "pkg:pypi/requests@2.32.0"}
        ],
        "source": {"type": "directory"},
        "schema": {"version": "16.0.0"},
    },
}

COMMANDS = {
    "semgrep": ("sast", ["semgrep", "scan", "--json", "--config", ".semgrep.yml", "{target}"]),
    "trivy": ("sca", ["trivy", "fs", "--format", "json", "{target}"]),
    "checkov": ("iac", ["checkov", "-d", "{target}", "--output", "json"]),
    "syft": ("sbom", ["syft", "scan", "{target}", "--output", "json"]),
}

# A fake tool answers version calls, records its argv and cwd, then replays canned output.
FAKE_TOOL = """#!{python} -I
import json, pathlib, sys
here = pathlib.Path({home!r})
name = {name!r}
args = sys.argv[1:]
if args[:1] in (["--version"], ["version"], ["-v"]):
    answer = here / (name + ".version")
    print(answer.read_text() if answer.exists() else "1.0.0")
    sys.exit(0)
with (here / (name + ".calls")).open("a") as log:
    log.write(json.dumps({{"argv": args, "cwd": str(pathlib.Path.cwd())}}) + "\\n")
sys.stderr.write((here / (name + ".stderr")).read_text())
sys.stdout.buffer.write((here / (name + ".stdout")).read_bytes())
sys.exit(int((here / (name + ".exit")).read_text()))
"""


def trivy_vuln(**overrides: object) -> dict:
    vuln = {
        "VulnerabilityID": "CVE-2024-0001",
        "PkgName": "badlib",
        "PkgIdentifier": {"PURL": "pkg:pypi/badlib@1.0.0"},
        "InstalledVersion": "1.0.0",
        "Severity": "CRITICAL",
        "Title": "remote code execution",
    }
    vuln.update(overrides)
    return {k: v for k, v in vuln.items() if v is not None}


def trivy_report(*vulns: dict, **result_extra: object) -> dict:
    result = {"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip"}
    if vulns:
        result["Vulnerabilities"] = list(vulns)
    result.update(result_extra)
    return {**CLEAN["trivy"], "Results": [result]}


def semgrep_finding(**extra: object) -> dict:
    return {
        "check_id": "dangerous-eval",
        "path": "app.py",
        "start": {"line": 1, "col": 1},
        "end": {"line": 1, "col": 9},
        "extra": {"severity": "ERROR", "message": "eval", **extra},
    }


@dataclass
class Outcome:
    exit_code: int
    output: str
    bundle: Path

    @property
    def blocked(self) -> bool:
        return self.exit_code != 0

    @property
    def crashed(self) -> bool:
        return "Traceback (most recent call last)" in self.output

    def files(self) -> dict[str, bytes]:
        with zipfile.ZipFile(self.bundle) as zf:
            return {name: zf.read(name) for name in zf.namelist()}

    def pdrs(self) -> dict[str, dict]:
        return {n: json.loads(b) for n, b in self.files().items() if n.startswith("pdr/")}


@dataclass
class Gate:
    """A project directory plus fake tools; `scan()` runs the real CLI against it."""

    root: Path
    project: Path
    tools: Path
    config: dict = field(default_factory=dict)

    def tool(self, name: str, stdout: object = None, exit_code: int = 0, stderr: str = "") -> None:
        """Install a fake tool. `stdout` may be bytes, a string, or anything JSON can hold."""
        if stdout is None:
            stdout = CLEAN.get(name, "")
        if not isinstance(stdout, bytes):
            stdout = (stdout if isinstance(stdout, str) else json.dumps(stdout)).encode()
        (self.tools / f"{name}.stdout").write_bytes(stdout)
        (self.tools / f"{name}.stderr").write_text(stderr)
        (self.tools / f"{name}.exit").write_text(str(exit_code))
        self.script(name, FAKE_TOOL.format(python=sys.executable, home=str(self.tools), name=name))

    def script(self, name: str, body: str) -> None:
        path = self.tools / name
        path.write_text(body)
        path.chmod(0o755)

    def install_cosign(self) -> None:
        """One that checks signatures. "cosign.pub" is the key of whoever signs the bundles."""
        script = Path(fake_cosign.__file__).read_text(encoding="utf-8")
        self.script("cosign", f"#!{sys.executable} -I\n{script}")
        (self.root / "cosign.pub").write_text(fake_cosign.KEYLESS)

    def calls(self, name: str) -> list[dict]:
        log = self.tools / f"{name}.calls"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def configure(self, *names: str, **sentinel_extra: object) -> dict:
        """Write sentinel.yaml (JSON is valid YAML) with the named scanners, all required."""
        self.config = {
            "version": "0.1.0",
            "policy_version": "0.1.0",
            "scanners": [
                {"name": n, "type": COMMANDS[n][0], "command": COMMANDS[n][1], "required": True}
                for n in names
            ],
            "signing": {"tool": "cosign", "required": True},
            **sentinel_extra,
        }
        self.write_config()
        return self.config

    def use_repo_policy(self) -> None:
        """Judge the project with the sentinel.yaml and rules this repository really ships."""
        for path in [REPO / "sentinel.yaml", *REPO.glob(".*.yml"), *REPO.glob(".*.yaml")]:
            shutil.copy(path, self.project / path.name)

    def write_config(self, where: Path | None = None) -> None:
        target = (where or self.project) / "sentinel.yaml"
        target.write_text(json.dumps({"sentinel": self.config}, indent=2))

    def run_tool(self, name: str, *args: str) -> str:
        """Call a fake directly, to show that it reports what a test relies on."""
        return subprocess.run(
            [str(self.tools / name), *args], cwd=self.project, capture_output=True, text=True
        ).stdout

    def run(
        self, *args: str, cwd: Path | None = None, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        clean_env = {
            "PATH": f"{self.tools}:/usr/bin:/bin",
            "HOME": str(self.root),
            "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
            "COLUMNS": "200",
            "NO_COLOR": "1",
        }
        return subprocess.run(
            [sys.executable, "-c", "from sentinel.cli.main import app; app()", *args],
            cwd=cwd or self.project,
            env={**clean_env, **(env or {})},
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60,
        )

    def scan(
        self,
        target: str = ".",
        *options: str,
        pre: tuple[str, ...] = (),
        sign: bool = False,
        output: str = "../evidence.zip",
        env: dict[str, str] | None = None,
    ) -> Outcome:
        flags = [] if sign else ["--skip-signing"]
        done = self.run(*pre, "scan", "--output", output, *flags, *options, "--", target, env=env)
        bundle = self.project / output
        return Outcome(done.returncode, done.stdout + done.stderr, bundle)


@pytest.fixture()
def gate(tmp_path: Path) -> Gate:
    return make_gate(tmp_path)


def make_gate(root: Path) -> Gate:
    project = root / "project"
    tools = root / "tools"
    project.mkdir()
    tools.mkdir()
    (project / "app.py").write_text("print('hello')\n")
    (project / ".semgrep.yml").write_text("rules: []\n")
    built = Gate(root, project, tools)
    for name in COMMANDS:
        built.tool(name)
    built.tool("cosign")
    # Fresh data, or this repository's own policy would block everything for that reason alone.
    fresh = {"Version": "0.69.3", "VulnerabilityDB": {"UpdatedAt": datetime.now(UTC).isoformat()}}
    (tools / "trivy.version").write_text(json.dumps(fresh))
    return built
