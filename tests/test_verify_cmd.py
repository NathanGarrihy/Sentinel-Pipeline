"""`sentinel scan` with untrusted code, and `sentinel verify` on the result.

The real CLI runs in-process with a fake semgrep and cosign on PATH. Tampering with bundles
is covered in tests/redteam/test_verify.py.
"""

import json
import os
import sys
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sentinel.cli.main import app
from tests.helpers import SIGNATURE

CONFIG = """\
sentinel:
  version: "1"
  policy_version: "1"
  scanners:
    - name: semgrep
      command: [semgrep, --config, rules.yml, "{target}"]
      type: sast
  signing: {tool: cosign}
"""

# Reports one finding per rule in the rules file it is given, and the folder it ran in.
FAKE_SEMGREP = """#!%s
import json, os, sys
rules = open(sys.argv[2]).read().split()
json.dump({"results": [{"check_id": r, "path": "app.py"} for r in rules],
           "paths": {"scanned": sorted(os.listdir("."))}}, sys.stdout)
"""

FAKE_COSIGN = """#!%s
import os, sys
with open(os.environ["COSIGN_LOG"], "a") as log:
    log.write(" ".join(sys.argv[1:]) + "\\n")
if sys.argv[1] == "sign-blob":
    open(sys.argv[sys.argv.index("--bundle") + 1], "w").write(%r)
"""


@pytest.fixture()
def place(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """trusted/ holds a policy with one rule; candidate/ holds the code and a lax policy."""
    for name in ("trusted", "candidate", "bin"):
        (tmp_path / name).mkdir()
    semgrep, cosign = FAKE_SEMGREP % sys.executable, FAKE_COSIGN % (sys.executable, SIGNATURE)
    for name, script in (("semgrep", semgrep), ("cosign", cosign)):
        (tmp_path / "bin" / name).write_text(script)
        (tmp_path / "bin" / name).chmod(0o755)
    for name, rules in (("trusted", "no-eval"), ("candidate", "")):
        (tmp_path / name / "sentinel.yaml").write_text(CONFIG)
        (tmp_path / name / "rules.yml").write_text(rules)
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("COSIGN_LOG", str(tmp_path / "cosign.log"))
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _run(*args: str):
    return CliRunner().invoke(app, list(args))


class TestPolicyAuthority:
    def test_the_code_being_judged_cannot_bring_its_own_rules(self, place: Path) -> None:
        own_rules = _run("--config", "candidate/sentinel.yaml", "scan", "candidate",
                         "--skip-signing")
        assert own_rules.exit_code == 0  # this is what the old workflow did
        base_rules = _run("--policy-from", "trusted", "scan", "candidate", "--skip-signing")
        assert base_rules.exit_code == 1
        assert "no-eval" in base_rules.output

    def test_policy_inside_the_target_is_refused(self, place: Path) -> None:
        result = _run("--policy-from", "trusted", "scan", ".", "--skip-signing")
        assert result.exit_code == 1
        assert "the target controls the policy" in " ".join(result.output.split())

    def test_scanners_see_only_policy_files_in_their_folder(self, place: Path) -> None:
        (place / "trusted" / ".trivyignore").write_text("CVE-1")
        _run("--policy-from", "trusted", "scan", "candidate", "--skip-signing")
        with zipfile.ZipFile("evidence.zip") as zf:
            report = json.loads(zf.read("raw/semgrep-output.json"))
        assert report["paths"]["scanned"] == ["rules.yml", "sentinel.yaml"]


class TestVerify:
    def _scan(self, *options: str) -> None:
        assert _run("--config", "candidate/sentinel.yaml", "scan", "candidate",
                    *options).exit_code == 0

    def _cosign_call(self) -> str:
        return Path("cosign.log").read_text().splitlines()[-1]

    def test_needs_no_policy_file(self, place: Path) -> None:
        self._scan()
        os.chdir(place / "bin")
        assert _run("verify", str(place / "evidence.zip"), "--key", "k").exit_code == 0

    def test_identity_and_issuer_reach_cosign(self, place: Path) -> None:
        self._scan()
        assert _run("verify", "evidence.zip", "--identity", "me", "--issuer", "idp").exit_code == 0
        call = self._cosign_call()
        assert call.startswith(
            "verify-blob --certificate-identity me --certificate-oidc-issuer idp --bundle "
        )
        assert "insecure" not in call

    @pytest.mark.parametrize(
        "options",
        [("--identity", "me"), ("--issuer", "idp"),
         ("--key", "k", "--identity", "me", "--issuer", "idp")],
    )
    def test_half_a_signer_is_an_error(self, place: Path, options: tuple[str, ...]) -> None:
        self._scan()
        assert _run("verify", "evidence.zip", *options).exit_code == 1

    def test_unsigned_is_never_called_verified(self, place: Path) -> None:
        self._scan("--skip-signing")
        for options in ((), ("--identity", "me", "--issuer", "idp")):
            result = _run("verify", "evidence.zip", *options)
            assert result.exit_code == 3
            assert "UNSIGNED" in result.output
            assert "contents verified" not in result.output

    def test_signature_is_not_checked_unless_a_signer_is_named(self, place: Path) -> None:
        self._scan()
        result = _run("verify", "evidence.zip")
        assert result.exit_code == 3
        assert "NOT CHECKED" in result.output

    def test_named_policy_must_be_the_one_that_judged(self, place: Path) -> None:
        self._scan()
        key = ("--key", "k")
        assert _run("--policy-from", "candidate", "verify", "evidence.zip", *key).exit_code == 0
        result = _run("--policy-from", "trusted", "verify", "evidence.zip", *key)
        assert result.exit_code == 1
        assert "another policy" in result.output
