"""Builders shared by the unit tests."""

from sentinel.core.config import ScannerType
from sentinel.core.executor import make_result
from sentinel.core.policy import Policy
from sentinel.models.inventory import DependencyFile, Inventory
from sentinel.models.scan_result import ScanResult

TARGET_HASH = ("directory-tree-sha256", "ab" * 32)

# What cosign 3 writes, as far as Sentinel looks at it
SIGNATURE = '{"mediaType": "v0.3", "verificationMaterial": {}, "messageSignature": {}}'


def make_inventory(
    *unpinned: str,
    pinned: tuple[str, ...] = (),
    marked: tuple[str, ...] = (),
    utf_16: tuple[str, ...] = (),
    **sources: int,
) -> Inventory:
    """`make_inventory("a/requirements.txt", pinned=("go.mod",), py=3)`"""
    files = [(p, False) for p in unpinned] + [(p, True) for p in pinned]
    return Inventory(
        kind="folder",
        dependency_files=tuple(DependencyFile(path=p, pinned=ok) for p, ok in sorted(files)),
        source_files={f".{suffix}": n for suffix, n in sources.items()},
        skipped=(),
        out_of_reach=(),
        marked=marked,
        utf_16=utf_16,
    )


NOTHING_DECLARED = make_inventory()

TYPES = {
    "semgrep": ScannerType.SAST,
    "trivy": ScannerType.SCA,
    "checkov": ScannerType.IAC,
    "syft": ScannerType.SBOM,
}


def make_policy(
    rules: str = "",
    scanners: tuple[str, ...] = ("semgrep",),
    files: dict[str, bytes] | None = None,
    policy_version: str = "1.0.0",
) -> Policy:
    """A policy whose `policy:` section is the given YAML (indented by nothing)."""
    lines = ["sentinel:", '  version: "1"', f'  policy_version: "{policy_version}"', "  scanners:"]
    for name in scanners:
        kind = TYPES.get(name, ScannerType.SCA)
        lines.append(f'    - {{name: {name}, command: ["{name}", "{{target}}"], type: {kind}}}')
    lines += ["  signing: {tool: cosign}"]
    if rules:
        lines += ["  policy:"] + ["    " + line for line in rules.strip("\n").splitlines()]
    return Policy.from_files({**(files or {}), "sentinel.yaml": "\n".join(lines).encode()})


def make_scan_result(
    name: str = "semgrep",
    stdout: str = '{"results": []}',
    exit_code: int = 0,
    target: str = "/src",
    database: bytes | None = None,
) -> ScanResult:
    return ScanResult(
        scanner_name=name,
        scanner_type=TYPES.get(name, ScannerType.SCA),
        command=(name, target),
        target=target,
        result=make_result(stdout.encode(), b"", exit_code),
        database=database,
    )
