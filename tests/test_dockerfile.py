"""The image must judge like CI does: same tools, same policy."""

import re
from pathlib import Path

from sentinel.core.policy import load_policy

REPO = Path(__file__).resolve().parents[1]
DOCKERFILE = (REPO / "Dockerfile").read_text(encoding="utf-8")
CI = (REPO / ".github/actions/install-scanners/action.yml").read_text(encoding="utf-8")


def _one(pattern: str, text: str) -> str:
    found = re.findall(pattern, text, re.MULTILINE)
    assert len(found) == 1, f"{pattern}: {found}"
    return str(found[0])


def test_python_tools_have_the_versions_of_ci() -> None:
    """Both install from the same list, which has a checksum for every package."""
    for tool in ("semgrep", "checkov"):
        assert f"install-scanners/{tool}.txt" in DOCKERFILE
        assert f"$GITHUB_ACTION_PATH/{tool}.txt" in CI
        locked = (REPO / f".github/actions/install-scanners/{tool}.txt").read_text("utf-8")
        assert _one(rf"^{tool}==(\S+)", locked)


def test_downloads_have_the_versions_and_checksums_of_ci() -> None:
    in_ci = re.findall(r'VERSION: "([\d.]+)"\s+SHA256: (\w{64})', CI)
    in_image = re.findall(r"VERSION=([\d.]+) \\\s+SHA256=(\w{64})", DOCKERFILE)
    assert len(in_ci) == 2
    assert set(in_ci) < set(in_image)
    # CI installs cosign with an action, which has no checksum to compare.
    cosign = _one(r'cosign-release: "v([\d.]+)"', CI)
    assert [version for version, _ in set(in_image) - set(in_ci)] == [cosign]


def test_every_download_is_checked() -> None:
    assert DOCKERFILE.count("curl -") == DOCKERFILE.count("| sha256sum --check") == 3


def test_every_package_is_checked() -> None:
    installs = re.findall(r"pip install .*", DOCKERFILE)
    assert len(installs) == 4
    for line in installs:
        assert "--require-hashes" in line or "--no-deps --no-build-isolation" in line


def test_base_image_is_pinned_and_the_user_is_not_root() -> None:
    images = re.findall(r"^FROM (\S+)", DOCKERFILE, re.MULTILINE)
    assert re.search(r"@sha256:[0-9a-f]{64}$", images[0])
    assert set(images[1:]) == {"base"}
    assert re.findall(r"^USER (\d+)", DOCKERFILE, re.MULTILINE)[-1] != "0"


def test_only_the_database_is_kept_between_runs() -> None:
    """Semgrep's settings file in a shared volume stopped every scan by another user."""
    assert _one(r"^ENV (.+)$", DOCKERFILE) == "HOME=/tmp TRIVY_CACHE_DIR=/cache/trivy"


def test_the_whole_policy_is_in_the_image() -> None:
    copied = _one(r"WORKDIR /policy\nCOPY (.+) \./", DOCKERFILE).split()
    assert sorted(copied) == sorted(load_policy(REPO / "sentinel.yaml").files)
    allowed = (REPO / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert {f"!{name}" for name in copied} <= set(allowed)
