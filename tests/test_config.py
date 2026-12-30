import pytest
from pydantic import ValidationError

from sentinel.core.config import (
    ConfigNotFoundError,
    ConfigParseError,
    ScannerConfig,
    ScannerType,
    SentinelConfig,
    SigningConfig,
)
from sentinel.core.policy import load_policy


def _minimal_yaml(tmp_path, content: str):
    """Helper: write YAML content to a temp file and return its path."""
    f = tmp_path / "sentinel.yaml"
    f.write_text(content)
    return f


class TestScannerConfig:
    def test_valid_scanner(self) -> None:
        s = ScannerConfig(name="trivy", command=["trivy", "image"], type=ScannerType.SCA)
        assert s.name == "trivy"
        assert s.required is True  # default

    def test_empty_command_rejected(self) -> None:
        with pytest.raises(ValidationError, match="must not be empty"):
            ScannerConfig(name="bad", command=[], type=ScannerType.SAST)

    @pytest.mark.parametrize("limit", [0, -1, 1.5, "60", True, None, 10**9])
    def test_time_limit_must_be_a_sensible_number_of_seconds(self, limit: object) -> None:
        with pytest.raises(ValidationError):
            ScannerConfig(
                name="x", command=["x"], type=ScannerType.SAST, timeout_seconds=limit
            )

    def test_frozen(self) -> None:
        s = ScannerConfig(name="x", command=["x"], type=ScannerType.SAST)
        with pytest.raises(ValidationError):
            s.name = "y"  # type: ignore[misc]


class TestSentinelConfig:
    def test_empty_scanners_rejected(self) -> None:
        with pytest.raises(ValidationError, match="At least one scanner"):
            SentinelConfig(
                version="1.0",
                policy_version="0.1.0",
                scanners=[],
                signing=SigningConfig(tool="cosign"),
            )

    def test_valid_config(self) -> None:
        cfg = SentinelConfig(
            version="1.0",
            policy_version="0.1.0",
            scanners=[ScannerConfig(name="s", command=["s"], type=ScannerType.SAST)],
            signing=SigningConfig(tool="cosign"),
        )
        assert len(cfg.scanners) == 1
        assert cfg.signing.tool == "cosign"
        assert cfg.policy_version == "0.1.0"


class TestLoadConfig:
    def test_file_not_found(self, tmp_path) -> None:
        with pytest.raises(ConfigNotFoundError):
            load_policy(tmp_path / "nonexistent.yaml")

    def test_empty_file(self, tmp_path) -> None:
        path = _minimal_yaml(tmp_path, "")
        with pytest.raises(ConfigParseError, match="top-level 'sentinel' key"):
            load_policy(path)

    def test_missing_sentinel_key(self, tmp_path) -> None:
        path = _minimal_yaml(tmp_path, "other:\n  foo: bar\n")
        with pytest.raises(ConfigParseError, match="top-level 'sentinel' key"):
            load_policy(path)

    def test_invalid_yaml_syntax(self, tmp_path) -> None:
        path = _minimal_yaml(tmp_path, "sentinel:\n  scanners:\n  - name: bad\n    command: [")
        with pytest.raises(ConfigParseError):
            load_policy(path)

    def test_valid_file_loads(self, tmp_path) -> None:
        content = """\
sentinel:
  version: "1.0"
  policy_version: "0.1.0"
  scanners:
    - name: semgrep
      command: ["semgrep", "scan"]
      type: sast
  signing:
    tool: cosign
"""
        path = _minimal_yaml(tmp_path, content)
        cfg = load_policy(path).config
        assert cfg.version == "1.0"
        assert cfg.policy_version == "0.1.0"
        assert len(cfg.scanners) == 1
        assert cfg.scanners[0].name == "semgrep"
        assert cfg.signing.tool == "cosign"

    def test_optional_scanner(self, tmp_path) -> None:
        content = """\
sentinel:
  version: "1.0"
  policy_version: "0.1.0"
  scanners:
    - {name: semgrep, command: ["semgrep"], type: sast}
    - name: checkov
      command: ["checkov", "-d", "."]
      type: iac
      required: false
  signing:
    tool: cosign
"""
        path = _minimal_yaml(tmp_path, content)
        cfg = load_policy(path).config
        assert [s.required for s in cfg.scanners] == [True, False]
