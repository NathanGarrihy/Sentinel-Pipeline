"""Loading the policy: which files belong to it, and what is refused."""

from pathlib import Path

import pytest

from sentinel.core.config import ConfigParseError
from sentinel.core.policy import evidence_name, load_policy

BASE = """\
sentinel:
  version: "1"
  policy_version: "1"
  scanners:
    - name: semgrep
      command: [semgrep, scan, --config=rules/a.yml, "{target}"]
      type: sast
  signing: {tool: cosign}
"""


@pytest.fixture()
def folder(tmp_path: Path) -> Path:
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "a.yml").write_text("rules: []")
    (tmp_path / "unrelated.txt").write_text("not part of the policy")
    return tmp_path


def _load(folder: Path, extra: str = "", base: str = BASE):
    (folder / "sentinel.yaml").write_text(base + extra)
    return load_policy(folder / "sentinel.yaml")


class TestPolicyFiles:
    def test_holds_the_files_that_are_named_and_no_others(self, folder: Path) -> None:
        assert set(_load(folder).files) == {"sentinel.yaml", "rules/a.yml"}

    def test_a_folder_of_rules_is_taken_whole(self, folder: Path) -> None:
        (folder / "rules" / "b.yml").write_text("rules: []")
        policy = _load(folder, base=BASE.replace("rules/a.yml", "rules"))
        assert set(policy.files) == {"sentinel.yaml", "rules/a.yml", "rules/b.yml"}

    def test_vex_brings_its_evidence(self, folder: Path) -> None:
        (folder / "a.vex.json").write_text("{}")
        (folder / "a.evidence.json").write_text("{}")
        policy = _load(folder, "  policy: {vex: {files: [a.vex.json]}}\n")
        assert {"a.vex.json", "a.evidence.json"} <= set(policy.files)
        assert evidence_name("vex/a.vex.json") == "vex/a.evidence.json"

    def test_hash_changes_with_a_rule_file(self, folder: Path) -> None:
        before = _load(folder).sha256
        assert _load(folder).sha256 == before
        (folder / "rules" / "a.yml").write_text("rules: [none]")
        assert _load(folder).sha256 != before

    def test_written_copy_is_the_same_policy(self, folder: Path, tmp_path: Path) -> None:
        policy = _load(folder)
        copy = tmp_path / "copy"
        copy.mkdir()
        policy.write_to(copy)
        assert load_policy(copy / "sentinel.yaml").sha256 == policy.sha256

    @pytest.mark.parametrize(
        ("name", "message"),
        [
            ("rules/missing.yml", "not found"),
            ("../outside.yml", "inside the folder"),
            ("{absolute}", "inside the folder"),
            ("link.yml", "inside the folder"),
        ],
    )
    def test_a_file_that_cannot_be_hashed_is_refused(
        self, folder: Path, name: str, message: str
    ) -> None:
        outside = folder.parent / "outside.yml"
        outside.write_text("rules: []")
        (folder / "link.yml").symlink_to(outside)
        name = name.replace("{absolute}", str(outside))
        with pytest.raises(ConfigParseError, match=message):
            _load(folder, base=BASE.replace("rules/a.yml", name))

    def test_missing_vex_file_is_refused(self, folder: Path) -> None:
        with pytest.raises(ConfigParseError, match="VEX file not found"):
            _load(folder, "  policy: {vex: {files: [gone.json]}}\n")


class TestPolicySection:
    def test_defaults_block_on_high_and_accept_nothing(self, folder: Path) -> None:
        policy = _load(folder).config.policy
        assert {str(level) for _, level in policy.fail_on} == {"high"}
        assert policy.accepted_risks == []
        assert policy.vex.trusted_authors == []

    @pytest.mark.parametrize(
        "section",
        [
            "{fail_on: {sast: unknown}}",
            "{fail_on: {sast: none}}",
            "{fail_on: {sats: high}}",
            "{fail_onn: {sast: high}}",
            "{vex: {trusted_author: [me]}}",
            "{accepted_risks: [{id: A, package: b, reason: r, approver: p}]}",
            "{accepted_risks: [{id: A, package: b, reason: r, approver: p, expires: 1893456000}]}",
        ],
    )
    def test_mistakes_are_errors_that_name_the_setting(self, folder: Path, section: str) -> None:
        with pytest.raises(ConfigParseError, match=r"invalid settings\n  policy\."):
            _load(folder, f"  policy: {section}\n")
