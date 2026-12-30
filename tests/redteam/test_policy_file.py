"""Mistakes in the policy file, or in the command line, must not quietly weaken the gate."""

import pytest

from tests.redteam.conftest import Gate, trivy_report, trivy_vuln


def test_two_scanners_with_one_name_are_refused(gate: Gate) -> None:
    """They shared one raw file and one PDR, so the second hid the first."""
    gate.configure("trivy", "trivy")
    outcome = gate.scan()
    assert outcome.blocked
    assert not outcome.crashed


def test_second_scanner_cannot_overwrite_the_record_of_the_first(gate: Gate) -> None:
    gate.configure("trivy", "trivy")
    gate.config["scanners"][0]["command"] = ["trivy-bad"]
    gate.write_config()
    gate.tool("trivy-bad", trivy_report(trivy_vuln()), exit_code=1)
    outcome = gate.scan()
    assert outcome.blocked
    records = outcome.pdrs() if outcome.bundle.exists() else {}
    decisions = {pdr["decision"] for pdr in records.values()}
    assert decisions != {"PASS"}


@pytest.mark.parametrize("name", ["../../escape", "/tmp/escape", "a/b", "", ".", "x\n"])
def test_scanner_name_must_be_a_plain_name(gate: Gate, name: str) -> None:
    gate.configure("trivy")
    gate.config["scanners"][0]["name"] = name
    gate.write_config()
    outcome = gate.scan()
    assert outcome.blocked
    assert not outcome.crashed


@pytest.mark.parametrize("where", ["top", "scanner", "signing"])
def test_misspelt_setting_is_refused(gate: Gate, where: str) -> None:
    gate.configure("trivy")
    section = {
        "top": gate.config,
        "scanner": gate.config["scanners"][0],
        "signing": gate.config["signing"],
    }[where]
    section["requird"] = True
    gate.write_config()
    outcome = gate.scan()
    assert outcome.blocked
    assert not outcome.crashed


@pytest.mark.parametrize("target", ["--exit-code=0", "--help", "-", ""])
def test_target_cannot_be_read_as_a_scanner_option(gate: Gate, target: str) -> None:
    gate.configure("trivy")
    outcome = gate.scan(target)
    assert outcome.blocked
    assert not gate.calls("trivy")


def test_bundle_shows_the_command_that_ran(gate: Gate) -> None:
    """A scanner told to report only LOW findings looks clean; the auditor must see the flag."""
    gate.configure("trivy")
    gate.config["scanners"][0]["command"] = [
        "trivy", "fs", "--severity", "LOW", "--format", "json", "{target}",
    ]
    gate.write_config()
    contents = b"".join(gate.scan().files().values())
    assert b"--severity" in contents


def test_command_that_names_no_target_does_not_pass_unnoticed(gate: Gate) -> None:
    """`-d .` is relative to wherever scanners run; if that is an empty folder, all is clean."""
    gate.configure("trivy")
    gate.config["scanners"][0]["command"] = ["trivy", "fs", "--format", "json", "."]
    gate.write_config()
    outcome = gate.scan()
    scanned_project = [c["cwd"] for c in gate.calls("trivy")] == [str(gate.project)]
    assert outcome.blocked or scanned_project


def test_a_policy_that_can_never_block_is_refused(gate: Gate) -> None:
    config = gate.configure("trivy", "syft")
    for scanner in config["scanners"]:
        scanner["required"] = False
    gate.write_config()
    outcome = gate.scan()
    assert outcome.blocked and not outcome.crashed
    assert "required" in outcome.output
