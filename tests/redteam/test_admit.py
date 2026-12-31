"""`sentinel admit` is what a deployer relies on. Can an image get in without evidence of its own?

Every attack starts from a release that is let in, and changes one thing.
"""

import base64
import json
import shutil
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from sentinel.models.statement import STATEMENT_TYPE
from tests.redteam.conftest import Gate, make_gate, trivy_report, trivy_vuln
from tests.redteam.fake_cosign import KEYLESS, REGISTRY, envelope
from tests.redteam.test_verify import load, rebuild_as_of, remove_signature, save

STRANGER = "a stranger"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
DIGEST, OTHER_DIGEST = "a1" * 32, "b2" * 32
IMAGE = f"registry.example:5000/team/demo@sha256:{DIGEST}"
OTHER_IMAGE = f"registry.example:5000/team/demo@sha256:{OTHER_DIGEST}"


@dataclass
class Release:
    """A signed bundle, and a registry in which one image rests on it."""

    gate: Gate

    @property
    def bundle(self) -> Path:
        return self.gate.root / "evidence.zip"

    def statement(self) -> dict[str, Any]:
        """What `sentinel statement` says about the bundle as it is now."""
        done = self.gate.run("statement", str(self.bundle), "--commit", COMMIT)
        assert done.returncode == 0, done.stderr
        return json.loads(done.stdout)

    def in_toto(self, digest: str = DIGEST, **changes: Any) -> bytes:
        """The statement as `cosign attest` wraps it."""
        return json.dumps(
            {
                "_type": "https://in-toto.io/Statement/v0.1",
                "predicateType": STATEMENT_TYPE,
                "subject": [{"name": "team/demo", "digest": {"sha256": digest}}],
                "predicate": {**self.statement(), **changes},
            }
        ).encode()

    def push(self, digest: str, signers: list[str], *envelopes: dict[str, Any] | str) -> None:
        """Put an image into the registry, in place of what was known about it."""
        path = self.gate.tools / REGISTRY
        registry = json.loads(path.read_text()) if path.exists() else {}
        lines = [e if isinstance(e, str) else json.dumps(e) for e in envelopes]
        registry[digest] = {"signers": signers, "envelopes": lines}
        path.write_text(json.dumps(registry))

    def admit(
        self, image: str = IMAGE, *extra: str, pre: tuple[str, ...] = (), key: str = "cosign.pub"
    ) -> tuple[int, str]:
        options = ["--evidence", str(self.bundle), "--key", str(self.gate.root / key)]
        if "--max-age" not in extra:
            options += ["--max-age", "1"]
        done = self.gate.run(*pre, "admit", *options, *extra, "--", image)
        return done.returncode, done.stdout + done.stderr


@pytest.fixture(scope="session")
def template(tmp_path_factory: pytest.TempPathFactory) -> Gate:
    gate = make_gate(tmp_path_factory.mktemp("template"))
    gate.install_cosign()
    (gate.root / "stranger.pub").write_text(STRANGER)
    gate.configure("trivy", "syft")
    outcome = gate.scan(sign=True)
    assert outcome.exit_code == 0, outcome.output[-600:]
    release = Release(gate)
    release.push(DIGEST, [KEYLESS], envelope(KEYLESS, release.in_toto()))
    return gate


@pytest.fixture()
def release(template: Gate, tmp_path: Path) -> Release:
    root = tmp_path / "release"
    shutil.copytree(template.root, root)
    return Release(Gate(root, root / "project", root / "tools", dict(template.config)))


def test_a_genuine_release_is_let_in(release: Release) -> None:
    """Without this, a command that refuses everything would pass every other test here."""
    code, output = release.admit()
    assert code == 0, output
    assert f"ADMITTED: {IMAGE}" in output and COMMIT in output


def test_an_image_may_rest_on_two_bundles(release: Release) -> None:
    """The gate ran twice for the same code, and the build gave the same image."""
    second = envelope(KEYLESS, release.in_toto(evidence_sha256="c3" * 32))
    release.push(DIGEST, [KEYLESS], second, envelope(KEYLESS, release.in_toto()))
    code, output = release.admit()
    assert code == 0, output


# --- the image ---


def unsigned(release: Release) -> None:
    release.push(DIGEST, [], envelope(KEYLESS, release.in_toto()))


def signed_by_a_stranger(release: Release) -> None:
    release.push(DIGEST, [STRANGER], envelope(KEYLESS, release.in_toto()))


def without_statement(release: Release) -> None:
    release.push(DIGEST, [KEYLESS])


def statement_by_a_stranger(release: Release) -> None:
    release.push(DIGEST, [KEYLESS, STRANGER], envelope(STRANGER, release.in_toto()))


def statement_of_another_image(release: Release) -> None:
    release.push(DIGEST, [KEYLESS], envelope(KEYLESS, release.in_toto(OTHER_DIGEST)))


def evidence_of_another_image(release: Release) -> None:
    other = release.in_toto(evidence_sha256="c3" * 32)
    release.push(DIGEST, [KEYLESS], envelope(KEYLESS, other))


def another_type(release: Release) -> None:
    other = json.loads(release.in_toto()) | {"predicateType": "https://slsa.dev/provenance/v1"}
    release.push(DIGEST, [KEYLESS], envelope(KEYLESS, json.dumps(other).encode()))


def contradiction(release: Release) -> None:
    """The right bundle, but it was not judged by this policy."""
    other = release.in_toto(policy_sha256="d4" * 32)
    release.push(DIGEST, [KEYLESS], envelope(KEYLESS, other))


def part_unknown(release: Release) -> None:
    release.push(DIGEST, [KEYLESS], envelope(KEYLESS, release.in_toto(but="only for testing")))


def a_no_beside_the_yes(release: Release) -> None:
    """Judged again since, and the gate said FAIL. The older evidence is brought along."""
    no = release.in_toto(evidence_sha256="c3" * 32, verdict="FAIL")
    release.push(
        DIGEST, [KEYLESS], envelope(KEYLESS, release.in_toto()), envelope(KEYLESS, no)
    )


IMAGE_ATTACKS = [
    unsigned, signed_by_a_stranger, without_statement, statement_by_a_stranger,
    statement_of_another_image, evidence_of_another_image, another_type, contradiction,
    part_unknown, a_no_beside_the_yes,
]


@pytest.mark.parametrize("attack", IMAGE_ATTACKS, ids=lambda attack: attack.__name__)
def test_an_image_without_evidence_of_its_own_is_refused(
    release: Release, attack: Callable[[Release], None]
) -> None:
    attack(release)
    code, output = release.admit()
    assert code == 1 and "REFUSED" in output and "ADMITTED" not in output, output


@pytest.mark.parametrize("second", ["PAYLOAD", "payload"])
def test_an_envelope_with_two_payloads_is_refused(release: Release, second: str) -> None:
    """An old image, for which other evidence was signed once. Cosign up to 3.1.5 finds that
    signature good, and prints the forged statement beside it."""
    genuine = envelope(KEYLESS, release.in_toto(evidence_sha256="c3" * 32))
    forged = base64.b64encode(release.in_toto()).decode()
    line = json.dumps(genuine).replace('"payload":', f'"payload": "{forged}", "{second}":')
    release.push(DIGEST, [KEYLESS], line)
    code, output = release.admit()
    assert code == 1 and "REFUSED" in output, output


@pytest.mark.parametrize(
    "image",
    [
        "registry.example:5000/team/demo:latest",
        "registry.example:5000/team/demo",
        f"registry.example:5000/team/demo:v1@sha256:{DIGEST}",
        f"sha256:{DIGEST}",
        f"@sha256:{DIGEST}",
        f"--key=stranger.pub@sha256:{DIGEST}",
        f"registry.example:5000/team/demo@sha256:{DIGEST[:-1]}",
        f"registry.example:5000/team/demo@sha256:{DIGEST}\n",
        f"registry.example:5000/team/demo@sha256:{DIGEST} {OTHER_IMAGE}",
        "",
    ],
)
def test_an_image_is_only_named_by_its_digest(release: Release, image: str) -> None:
    code, output = release.admit(image)
    assert code == 1 and "by digest" in output, output


def test_evidence_does_not_let_a_second_image_in(release: Release) -> None:
    release.push(OTHER_DIGEST, [KEYLESS])
    assert release.admit(OTHER_IMAGE)[0] == 1
    assert release.admit(f"registry.example:5000/team/unknown@sha256:{'e5' * 32}")[0] == 1


# --- the evidence ---


def changed(release: Release) -> None:
    files = load(release.gate)
    files["raw/trivy-output.json"] += b" "
    save(release.gate, files)


def repacked(release: Release) -> None:
    """Every file in it is genuine, but it is not the zip that the statement names."""
    save(release.gate, load(release.gate))


def not_signed(release: Release) -> None:
    files = load(release.gate)
    remove_signature(files)
    save(release.gate, files)
    release.push(DIGEST, [KEYLESS], envelope(KEYLESS, release.in_toto()))


def newer_but_not_this_one(release: Release) -> None:
    assert release.gate.scan(sign=True).exit_code == 0


def missing(release: Release) -> None:
    release.bundle.unlink()


EVIDENCE_ATTACKS = [changed, repacked, not_signed, newer_but_not_this_one, missing]


@pytest.mark.parametrize("attack", EVIDENCE_ATTACKS, ids=lambda attack: attack.__name__)
def test_other_evidence_is_refused(release: Release, attack: Callable[[Release], None]) -> None:
    attack(release)
    code, output = release.admit()
    assert code == 1 and "REFUSED" in output and "ADMITTED" not in output, output
    assert "Traceback" not in output


def test_a_gate_that_said_fail_lets_nothing_in(release: Release) -> None:
    release.gate.tool("trivy", trivy_report(trivy_vuln()))
    assert release.gate.scan(sign=True).blocked
    release.push(DIGEST, [KEYLESS], envelope(KEYLESS, release.in_toto()))
    code, output = release.admit()
    assert code == 4 and "FAIL" in output, output
    # Nor if the signer writes the opposite on the image
    release.push(DIGEST, [KEYLESS], envelope(KEYLESS, release.in_toto(verdict="PASS")))
    assert release.admit()[0] == 4


def test_evidence_that_is_too_old_lets_nothing_in(release: Release) -> None:
    rebuild_as_of(release.gate, days_ago=40)
    release.push(DIGEST, [KEYLESS], envelope(KEYLESS, release.in_toto()))
    code, output = release.admit(IMAGE, "--max-age", "30")
    assert code == 5 and "40 days ago" in output, output
    assert release.admit(IMAGE, "--max-age", "41")[0] == 0


# --- who has to say so ---


def test_everything_must_be_by_the_signer_who_was_named(release: Release) -> None:
    assert release.admit(key="stranger.pub")[0] == 1
    everything = envelope(STRANGER, release.in_toto())
    release.push(DIGEST, [STRANGER], everything)
    code, output = release.admit(key="stranger.pub")
    assert code == 1 and "evidence" in output, output  # only the bundle is left to refuse


@pytest.mark.parametrize("left_out", ["--key", "--max-age", "--evidence"])
def test_nothing_that_matters_has_a_default(release: Release, left_out: str) -> None:
    options = {"--key": "../cosign.pub", "--max-age": "1", "--evidence": "../evidence.zip"}
    del options[left_out]
    done = release.gate.run("admit", IMAGE, *(part for pair in options.items() for part in pair))
    assert done.returncode in (1, 2) and left_out in done.stderr, done.stderr
    assert "ADMITTED" not in done.stdout


def test_the_policy_that_is_named_must_have_judged(release: Release) -> None:
    assert release.admit(pre=("--policy-from", "."))[0] == 0
    strict = release.gate.root / "strict"
    strict.mkdir()
    release.gate.config["policy_version"] = "strict"
    release.gate.write_config(strict)
    code, output = release.admit(pre=("--policy-from", str(strict)))
    assert code == 1 and "another policy" in output, output


# --- cosign itself ---


def inside(old: str, new: str) -> Callable[[str], str]:
    """Change what is in the payload of an envelope."""

    def change(line: str) -> str:
        parts = json.loads(line)
        payload = base64.b64decode(parts["payload"]).replace(old.encode(), new.encode())
        return json.dumps(parts | {"payload": base64.b64encode(payload).decode()})

    return change


BROKEN = {
    "crashes": "sys.exit(2)",
    "is-killed": "import os; os.kill(os.getpid(), 9)",
    "says-nothing": "",
    "talks": "print('Verified OK')",
    "prints-null": "print('null')",
    "prints-a-list": "print('[]')",
    "prints-half": "print('{\"payload\": \"')",
    "prints-too-deep": "print('[' * 100000)",
}


@pytest.mark.parametrize("does", BROKEN.values(), ids=BROKEN)
def test_a_broken_cosign_lets_nothing_in(release: Release, does: str) -> None:
    """The bundle is still checked by a good one, so that only the image is left to refuse."""
    good = release.gate.tools / "cosign"
    good.rename(release.gate.tools / "good-cosign")
    release.gate.script("cosign", f"""#!{sys.executable}
import os, sys
if sys.argv[1] == "verify-blob":
    os.execv({str(release.gate.tools / "good-cosign")!r}, ["cosign", *sys.argv[1:]])
{does}
""")
    code, output = release.admit()
    assert code == 1 and "REFUSED" in output, output
    assert "Traceback" not in output


def test_without_cosign_nothing_gets_in(release: Release) -> None:
    (release.gate.tools / "cosign").unlink()
    code, output = release.admit()
    assert code == 1 and "could not start cosign" in output, output


PRINTED: dict[str, tuple[Callable[[str], str], int, str]] = {
    "as-it-should-be": (lambda line: line, 0, "ADMITTED"),
    "but-it-failed": (lambda line: line, 1, "no statement by this signer"),
    "another-payload-type": (lambda line: line.replace("in-toto", "x"), 0, "other parts"),
    "a-part-twice": (lambda line: line.replace("{", '{"payload": "",', 1), 0, "twice"),
    "not-quite-base64": (lambda line: line.replace('"payload": "', '"payload": "!'), 0, "base64"),
    "nothing-signed": (lambda line: line.replace("signatures", "comment"), 0, "other parts"),
    "another-image": (inside(DIGEST, OTHER_DIGEST), 0, "about another image"),
    "another-type": (inside(STATEMENT_TYPE, "https://slsa.dev/provenance/v1"), 0, "another type"),
}


@pytest.mark.parametrize("case", PRINTED.values(), ids=PRINTED)
def test_what_cosign_prints_is_not_taken_for_granted(
    release: Release, case: tuple[Callable[[str], str], int, str]
) -> None:
    """With a cosign that finds everything good."""
    change, exit_code, expected = case
    line = change(json.dumps(envelope(KEYLESS, release.in_toto())))
    release.gate.script("cosign", f"""#!{sys.executable}
import sys
if sys.argv[1] == "verify-attestation":
    print({line!r})
    sys.exit({exit_code})
""")
    code, output = release.admit()
    assert code == (0 if expected == "ADMITTED" else 1) and expected in output, output
