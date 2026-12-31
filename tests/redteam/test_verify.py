"""`sentinel verify` is what a deployer relies on. Can a changed bundle get past it?

The fake cosign keeps a digest of what it "signed", so a changed manifest fails like the real one.
"""

import hashlib
import io
import json
import os
import stat
import struct
import subprocess
import sys
import zipfile
import zlib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest

from tests.redteam.conftest import CLEAN, Gate, trivy_report, trivy_vuln

FAKE_COSIGN = """#!{python} -I
import hashlib, json, pathlib, sys
args = sys.argv[1:]
if args[:1] == ["version"]: sys.exit(0)
blob = hashlib.sha256(pathlib.Path(args[-1]).read_bytes()).hexdigest()
bundle = pathlib.Path(args[args.index("--bundle") + 1])
signed = dict(mediaType="v0.3", verificationMaterial=dict(), messageSignature=dict(signature=blob))
if args[0] == "sign-blob":
    bundle.write_text(json.dumps(signed))
    sys.exit()
found = json.loads(bundle.read_text())
# Up to 2.6.4 and 3.1.2, the real one believes a key that comes with a signature in the old format
# (GHSA-fx35-mq7g-6g98). Go doesn't mind the case of names, nor names that it doesn't know.
old = dict((name.lower(), value) for name, value in found.items())
if "cert" in old and old.get("base64signature") == blob: sys.exit(0)
if found != signed: sys.exit("invalid signature")
"""

Files = dict[str, bytes]


@pytest.fixture()
def signed(gate: Gate) -> Gate:
    """A project whose signed bundle says PASS."""
    gate.script("cosign", FAKE_COSIGN.format(python=sys.executable))
    (gate.root / "cosign.pub").write_text("key")
    gate.configure("trivy", "syft")
    outcome = gate.scan(sign=True)
    assert outcome.exit_code == 0, outcome.output[-600:]
    return gate


def verify(gate: Gate, *extra: str, pre: tuple[str, ...] = ()) -> tuple[int, str]:
    bundle = str(gate.root / "evidence.zip")
    done = gate.run(*pre, "verify", "--key", str(gate.root / "cosign.pub"), *extra, bundle)
    return done.returncode, done.stdout + done.stderr


def assert_rejected(gate: Gate, *extra: str) -> None:
    code, output = verify(gate, *extra)
    assert code != 0, output
    assert "No such command" not in output
    assert "Traceback" not in output


def load(gate: Gate) -> Files:
    with zipfile.ZipFile(gate.root / "evidence.zip") as zf:
        return {name: zf.read(name) for name in zf.namelist()}


def save(gate: Gate, files: Files) -> None:
    with zipfile.ZipFile(gate.root / "evidence.zip", "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)


def remake_manifest(files: Files) -> None:
    """Make every hash right again, as a careful forger would."""
    manifest = json.loads(files["manifest.json"])
    manifest["files"] = {
        name: hashlib.sha256(data).hexdigest()
        for name, data in files.items()
        if name != "manifest.json" and not name.startswith("sign")
    }
    files["manifest.json"] = json.dumps(manifest, indent=2).encode()


def remove_signature(files: Files) -> None:
    for name in [n for n in files if n.startswith("signature")]:
        del files[name]
    files["signing_status.json"] = b'{"status": "skipped", "reason": null}'


def test_untouched_bundle_verifies(signed: Gate) -> None:
    code, output = verify(signed)
    assert code == 0, output
    save(signed, load(signed))  # repacking alone changes nothing that matters
    assert verify(signed)[0] == 0


def change(name: str, data: bytes) -> Callable[[Files], None]:
    return lambda files: files.update({name: data})


def drop(name: str) -> Callable[[Files], None]:
    return lambda files: [files.pop(n) for n in list(files) if name in n] and None


def edit_record(files: Files) -> None:
    record = json.loads(files["pdr/pdr-trivy.json"])
    record["target"] = "/srv/another-project"
    files["pdr/pdr-trivy.json"] = json.dumps(record).encode()


TAMPERING = {
    "raw-output-swapped": change("raw/trivy-output.json", b"{}"),
    "record-edited": edit_record,
    "policy-swapped": change("policy/sentinel.yaml", b"sentinel: {}"),
    "scanner-removed": drop("trivy"),
    "file-added": change("raw/extra.json", b"{}"),
    "manifest-emptied": change("manifest.json", b"{}"),
    "manifest-not-json": change("manifest.json", b"\xff"),
    "manifest-removed": drop("manifest"),
}


@pytest.mark.parametrize("tamper", TAMPERING.values(), ids=TAMPERING)
@pytest.mark.parametrize("careful", [False, True], ids=["plain", "hashes-redone"])
def test_changed_contents_are_rejected(
    signed: Gate, tamper: Callable[[Files], None], careful: bool
) -> None:
    files = load(signed)
    tamper(files)
    if careful and files.get("manifest.json", b"\xff") not in (b"{}", b"\xff"):
        remake_manifest(files)
    save(signed, files)
    assert_rejected(signed)


def test_removing_the_signature_never_gives_success(signed: Gate) -> None:
    files = load(signed)
    remove_signature(files)
    save(signed, files)
    code, output = verify(signed)
    assert code != 0
    assert "unsigned" in output.lower()


def forge(gate: Gate, **more: object) -> None:
    """Sign as somebody else, in cosign's old format, and bring the key to check it with."""
    files = load(gate)
    manifest = hashlib.sha256(files["manifest.json"]).hexdigest()
    forged = {"base64Signature": manifest, "cert": "the forger's public key", **more}
    files["signature.cosign-bundle.json"] = json.dumps(forged).encode()
    save(gate, files)


DISGUISES: dict[str, dict[str, object]] = {
    "none": {},
    "media-type": {"mediaType": "v0.3"},
    "all-parts": {"mediaType": "v0.3", "verificationMaterial": {}, "messageSignature": {}},
}


@pytest.mark.parametrize("disguise", DISGUISES.values(), ids=DISGUISES)
def test_a_forger_cannot_bring_the_key_to_check_the_signature_with(
    signed: Gate, disguise: dict[str, object]
) -> None:
    """Seen with cosign 2.4.1 and 3.1.2: exit 0, though another key was named."""
    forge(signed, **disguise)
    code, output = verify(signed)
    assert code == 1, output
    assert "old format" in " ".join(output.split())


def test_a_signature_that_could_not_be_verified_later_blocks_now(gate: Gate) -> None:
    """Cosign 2 signs in the old format unless told otherwise."""
    gate.script("cosign", f"""#!{sys.executable} -I
import pathlib, sys
if sys.argv[1] == "sign-blob":
    file = pathlib.Path(sys.argv[sys.argv.index("--bundle") + 1])
    file.write_text('{{"base64Signature": "MEUC", "cert": "LS0t"}}')
""")
    gate.configure("trivy")
    outcome = gate.scan(sign=True)
    assert outcome.exit_code == 1
    assert "old format" in " ".join(outcome.output.split())
    assert "signature.cosign-bundle.json" not in outcome.files()


def test_verdict_must_follow_from_the_evidence(signed: Gate) -> None:
    """Consistent hashes, but the raw report holds a CRITICAL finding the record denies."""
    files = load(signed)
    bad = json.dumps(trivy_report(trivy_vuln())).encode()
    record = json.loads(files["pdr/pdr-trivy.json"])
    record["evidence_sha256"] = hashlib.sha256(bad).hexdigest()
    files["raw/trivy-output.json"] = bad
    files["pdr/pdr-trivy.json"] = json.dumps(record).encode()
    remake_manifest(files)
    remove_signature(files)
    save(signed, files)
    code, output = verify(signed)
    assert code != 0
    assert "does not follow" in output or "decision" in output or "evidence" in output.lower()


def test_genuine_fail_record_does_not_verify_as_a_go(signed: Gate) -> None:
    signed.tool("trivy", trivy_report(trivy_vuln()))
    assert signed.scan(sign=True).blocked
    assert_rejected(signed)


def test_signature_nobody_checked_is_not_success(signed: Gate) -> None:
    done = signed.run("verify", str(signed.root / "evidence.zip"))
    assert done.returncode != 0


def test_bundle_for_other_code_is_noticed(signed: Gate) -> None:
    assert verify(signed, "--target", str(signed.project))[0] == 0
    (signed.project / "app.py").write_text("eval(input())\n")
    assert_rejected(signed, "--target", str(signed.project))


def test_policy_from_is_not_silently_ignored(signed: Gate) -> None:
    """A bundle judged by a lax policy, checked by someone who names the strict one."""
    strict = signed.root / "strict"
    strict.mkdir()
    signed.config["policy_version"] = "strict"
    signed.write_config(strict)
    code, output = verify(signed, pre=("--policy-from", str(strict)))
    assert code != 0, output


# --- zip tricks: two programs must not see two different bundles ---


def raw_zip(gate: Gate) -> bytes:
    return (gate.root / "evidence.zip").read_bytes()


def with_entry(
    gate: Gate, name: str, data: bytes = b"x", mode: int = 0, extra: bytes = b""
) -> bytes:
    buffer = io.BytesIO(raw_zip(gate))
    with zipfile.ZipFile(buffer, "a") as zf:
        info = zipfile.ZipInfo(name)
        info.external_attr = mode << 16
        info.extra = extra
        zf.writestr(info, data)
    return buffer.getvalue()


def unicode_path(gate: Gate) -> bytes:
    """Info-ZIP's extra field 0x7075 gives a file a second name that `unzip` prefers."""
    files = load(gate)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, data in files.items():
            info = zipfile.ZipInfo(name)
            if name == "raw/trivy-output.json":
                other = b"raw/other.json"
                crc = zlib.crc32(name.encode())
                body = struct.pack("<BL", 1, crc) + other
                info.extra = struct.pack("<HH", 0x7075, len(body)) + body
            zf.writestr(info, data)
    return buffer.getvalue()


def lying_local_header(gate: Gate) -> bytes:
    """The header before the data says another size than the index at the end."""
    data = bytearray(raw_zip(gate))
    with zipfile.ZipFile(io.BytesIO(bytes(data))) as zf:
        at = zf.getinfo("raw/trivy-output.json").header_offset
    size = struct.unpack_from("<L", data, at + 22)[0]
    struct.pack_into("<L", data, at + 22, size + 1)
    return bytes(data)


ZIP_TRICKS: dict[str, Callable[[Gate], bytes]] = {
    "same-name-twice": lambda g: with_entry(g, "raw/trivy-output.json", b"{}"),
    "same-name-other-case": lambda g: with_entry(g, "RAW/trivy-output.json"),
    "path-traversal": lambda g: with_entry(g, "../../escape"),
    "absolute-path": lambda g: with_entry(g, "/etc/escape"),
    "backslash-path": lambda g: with_entry(g, "raw\\escape"),
    "symlink": lambda g: with_entry(g, "raw/link", b"/etc/passwd", mode=stat.S_IFLNK | 0o777),
    "folder-entry": lambda g: with_entry(g, "raw/empty/"),
    "bytes-before": lambda g: b"#!/bin/sh\nexit\n" + raw_zip(g),
    "bytes-after": lambda g: raw_zip(g) + b"trailing",
    "cut-short": lambda g: raw_zip(g)[:-30],
    "two-names-for-one-file": unicode_path,
    "header-and-index-disagree": lying_local_header,
    "not-a-zip": lambda _: b"hello",
    "empty-file": lambda _: b"",
}


@pytest.mark.parametrize("trick", ZIP_TRICKS.values(), ids=ZIP_TRICKS)
@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_zip_tricks_are_rejected(signed: Gate, trick: Callable[[Gate], bytes]) -> None:
    changed = trick(signed)
    (signed.root / "evidence.zip").write_bytes(changed)
    assert_rejected(signed)


def test_verify_is_not_a_zip_bomb_trigger(signed: Gate) -> None:
    files = load(signed)
    with zipfile.ZipFile(signed.root / "evidence.zip", "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
        with zf.open("raw/bomb.json", "w", force_zip64=True) as stream:
            for _ in range(600):
                stream.write(bytes(1024 * 1024))
    assert_rejected(signed)


@pytest.mark.parametrize("name", ["règles.yml", "rules (1).yml", "a,b.yml"])
def test_a_bundle_the_gate_writes_can_be_verified(signed: Gate, name: str) -> None:
    """Either refuse the policy file's name before scanning, or accept it when verifying."""
    (signed.project / name).write_text("rules: []\n")
    signed.configure("semgrep")
    signed.config["scanners"][0]["command"][4] = name
    signed.write_config()
    signed.tool("semgrep", CLEAN["semgrep"])
    if signed.scan(sign=True).exit_code == 0:
        code, output = verify(signed)
        assert code == 0, output


def test_verify_leaves_the_bundle_alone(signed: Gate) -> None:
    before = raw_zip(signed)
    verify(signed)
    assert raw_zip(signed) == before


def rebuild_as_of(gate: Gate, days_ago: int) -> None:
    """A genuine, signed bundle from another day, made by scanning with the clock turned back."""
    clock = (
        "import datetime as d, runpy, sys\n"
        "class Then(d.datetime):\n"
        "    @classmethod\n"
        f"    def now(cls, tz=None): return d.datetime.now(tz) - d.timedelta(days={days_ago})\n"
        "import sentinel.core.pdr_factory as f\n"
        "f.datetime = Then\n"
        "from sentinel.cli.main import app\n"
        "app()\n"
    )
    env = {"PATH": f"{gate.tools}:/usr/bin:/bin", "PYTHONPATH": os.environ.get("PYTHONPATH", "")}
    done = subprocess.run(
        [sys.executable, "-c", clock, "scan", ".", "-o", "../evidence.zip"],
        cwd=gate.project, env=env, capture_output=True, text=True, check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr


def test_an_old_genuine_bundle_does_not_open_a_gate_that_asks_for_a_fresh_one(
    signed: Gate,
) -> None:
    assert verify(signed, "--max-age", "1")[0] == 0
    rebuild_as_of(signed, days_ago=40)
    assert verify(signed)[0] == 0  # an auditor can still check it
    code, output = verify(signed, "--max-age", "30")
    assert code == 5 and "40 days ago" in output
    assert verify(signed, "--max-age", "41")[0] == 0


def test_an_acceptance_that_ran_out_does_not_open_the_gate_again(signed: Gate) -> None:
    yesterday = (datetime.now(UTC) - timedelta(days=1)).date().isoformat()
    signed.tool("trivy", trivy_report(trivy_vuln()))
    risk = {"id": "CVE-2024-0001", "package": "badlib", "reason": "r", "approver": "Jane"}
    signed.configure("trivy", policy={"accepted_risks": [{**risk, "expires": yesterday}]})
    rebuild_as_of(signed, days_ago=2)
    code, output = verify(signed)
    assert code == 0 and "Expired since" in output and "Jane" in output
    assert verify(signed, "--max-age", "30")[0] == 5


def test_max_age_does_not_hide_that_nobody_checked_the_signature(signed: Gate) -> None:
    rebuild_as_of(signed, days_ago=40)
    bundle = str(signed.root / "evidence.zip")
    assert signed.run("verify", bundle, "--max-age", "1").returncode == 3
    assert signed.run("verify", bundle, "--max-age", "0").returncode == 2  # not a number of days
    assert signed.run("verify", bundle, "--max-age", "9" * 30).returncode == 2
