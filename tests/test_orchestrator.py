from unittest.mock import MagicMock

import pytest

from sentinel.core.config import ScannerConfig, ScannerType, SentinelConfig, SigningConfig
from sentinel.core.orchestrator import inject_target, run_scan, scanner_environment
from sentinel.models.execution import ExecutionResult


def _make_result(stdout: str = "", exit_code: int = 0) -> ExecutionResult:
    import hashlib
    return ExecutionResult(
        stdout=stdout,
        stderr="",
        exit_code=exit_code,
        output_hash=hashlib.sha256(stdout.encode()).hexdigest(),
    )


def test_scanners_get_no_settings_and_no_signing_secrets() -> None:
    harmless = {"PATH": "/bin", "HTTPS_PROXY": "p", "TRIVY_DB_REPOSITORY": "mirror"}
    settings = {"TRIVY_SEVERITY": "LOW", "semgrep_baseline_commit": "x", "SYFT_EXCLUDE": "**"}
    secrets = {"ACTIONS_ID_TOKEN_REQUEST_URL": "u", "COSIGN_PASSWORD": "p"}
    kept, ignored = scanner_environment({**harmless, **settings, **secrets})
    assert kept == harmless
    assert ignored == sorted(settings)


def _make_config(scanners: list[ScannerConfig]) -> SentinelConfig:
    return SentinelConfig(
        version="0.1.0",
        policy_version="0.1.0",
        scanners=scanners,
        signing=SigningConfig(tool="cosign", required=True),
    )


class TestInjectTarget:
    def test_replaces_placeholder(self) -> None:
        cmd = ["trivy", "image", "--format", "json", "{target}"]
        assert inject_target(cmd, "myapp:latest") == [
            "trivy", "image", "--format", "json", "myapp:latest"
        ]

    def test_replaces_multiple_occurrences(self) -> None:
        cmd = ["tool", "{target}", "--label", "{target}"]
        assert inject_target(cmd, "foo") == ["tool", "foo", "--label", "foo"]

    def test_no_placeholder_returns_command_unchanged(self) -> None:
        cmd = ["checkov", "-d", ".", "--output", "json"]
        assert inject_target(cmd, "myapp:latest") == cmd

    def test_empty_target_string(self) -> None:
        cmd = ["semgrep", "scan", "{target}"]
        assert inject_target(cmd, "") == ["semgrep", "scan", ""]

    def test_does_not_mutate_original(self) -> None:
        cmd = ["trivy", "{target}"]
        original = cmd.copy()
        inject_target(cmd, "foo")
        assert cmd == original


class TestRunScan:
    def _make_mock_executor(self, results: list[ExecutionResult]) -> MagicMock:
        executor = MagicMock()
        queue = iter(results)
        executor.execute.side_effect = lambda command, timeout=None: (
            _make_result() if "version" in command else next(queue)
        )
        return executor

    def test_returns_one_result_per_scanner(self) -> None:
        config = _make_config([
            ScannerConfig(name="semgrep", command=["semgrep", "{target}"], type=ScannerType.SAST),
            ScannerConfig(name="trivy", command=["trivy", "{target}"], type=ScannerType.SCA),
        ])
        executor = self._make_mock_executor([_make_result("out1"), _make_result("out2")])

        results = run_scan(config, ".", executor)

        assert len(results) == 2
        assert results[0].scanner_name == "semgrep"
        assert results[1].scanner_name == "trivy"

    def test_target_stored_on_scan_result(self) -> None:
        config = _make_config([
            ScannerConfig(name="trivy", command=["trivy", "{target}"], type=ScannerType.SCA),
        ])
        executor = self._make_mock_executor([_make_result()])

        results = run_scan(config, "myapp:latest", executor)

        assert results[0].target == "myapp:latest"

    def test_target_is_injected_into_command(self) -> None:
        config = _make_config([
            ScannerConfig(
                name="trivy",
                command=["trivy", "image", "{target}"],
                type=ScannerType.SCA,
            ),
        ])
        executor = self._make_mock_executor([_make_result()])

        run_scan(config, "myapp:latest", executor)

        assert executor.execute.call_args_list[0].args == (["trivy", "image", "myapp:latest"],)

    def test_scan_result_preserves_scanner_type(self) -> None:
        config = _make_config([
            ScannerConfig(name="syft", command=["syft", "{target}"], type=ScannerType.SBOM),
        ])
        executor = self._make_mock_executor([_make_result()])

        results = run_scan(config, "myapp:latest", executor)

        assert results[0].scanner_type == ScannerType.SBOM

    def test_scan_result_command_is_injected_tuple(self) -> None:
        config = _make_config([
            ScannerConfig(name="trivy", command=["trivy", "{target}"], type=ScannerType.SCA),
        ])
        executor = self._make_mock_executor([_make_result()])

        results = run_scan(config, "myapp:latest", executor)

        assert results[0].command == ("trivy", "myapp:latest")

    def test_all_scanners_run_even_if_one_exits_nonzero(self) -> None:
        """Non-zero exit must not abort the loop — all scanners must run."""
        config = _make_config([
            ScannerConfig(name="semgrep", command=["semgrep", "{target}"], type=ScannerType.SAST),
            ScannerConfig(name="trivy", command=["trivy", "{target}"], type=ScannerType.SCA),
        ])
        executor = self._make_mock_executor([
            _make_result(exit_code=1),  # semgrep finds issues
            _make_result(exit_code=0),  # trivy clean
        ])

        results = run_scan(config, ".", executor)

        assert len(results) == 2
        assert [c.args[0][0] for c in executor.execute.call_args_list[:2]] == ["semgrep", "trivy"]

    def test_execution_result_is_passed_through(self) -> None:
        execution = _make_result(stdout="findings", exit_code=1)
        config = _make_config([
            ScannerConfig(name="semgrep", command=["semgrep", "{target}"], type=ScannerType.SAST),
        ])
        executor = self._make_mock_executor([execution])

        results = run_scan(config, ".", executor)

        assert results[0].result is execution

    @pytest.mark.parametrize("cache", [[], ["--cache-dir", "/c"], ["--cache-dir=/c"]])
    def test_trivy_is_asked_about_its_database_after_the_scan(self, cache: list[str]) -> None:
        """After, because the scan downloads the data. The same cache folder, or it is another."""
        command = ["/opt/trivy", "fs", *cache, "{target}"]
        config = _make_config([ScannerConfig(name="trivy", command=command, type=ScannerType.SCA)])
        executor = MagicMock()
        executor.execute.side_effect = [_make_result("report"), _make_result("age")]

        (result,) = run_scan(config, "app", executor)

        assert executor.execute.call_args_list[1].args[0] == [
            "/opt/trivy", "version", "--format", "json", *cache
        ]
        assert result.database == b"age"
        assert result.result.stdout == "report"

    def test_each_scanner_gets_its_own_time_limit(self) -> None:
        config = _make_config([
            ScannerConfig(name="semgrep", command=["semgrep", "{target}"], type=ScannerType.SAST,
                          timeout_seconds=900),
            ScannerConfig(name="syft", command=["syft", "{target}"], type=ScannerType.SBOM),
        ])
        executor = self._make_mock_executor([_make_result(), _make_result()])
        run_scan(config, "app", executor)
        limits = [call.kwargs["timeout"] for call in executor.execute.call_args_list]
        assert limits == [900, 300]

    def test_other_scanners_have_no_database(self) -> None:
        config = _make_config([
            ScannerConfig(name="syft", command=["syft", "{target}"], type=ScannerType.SBOM),
        ])
        (result,) = run_scan(config, "app", self._make_mock_executor([_make_result()]))
        assert result.database is None

    @pytest.mark.parametrize("name", [".checkov.yaml", ".checkov.yml"])
    def test_checkov_is_not_started_on_a_target_that_would_configure_it(
        self, tmp_path, name: str
    ) -> None:
        """Its settings file can skip checks, and can make checkov import the target's Python."""
        (tmp_path / name).write_text("external-checks-dir: [checks]")
        config = _make_config([
            ScannerConfig(name="checkov", command=["checkov", "{target}"], type=ScannerType.IAC),
        ])
        executor = self._make_mock_executor([])

        (result,) = run_scan(config, str(tmp_path), executor)

        executor.execute.assert_not_called()
        assert result.result.exit_code == 126
        assert name in result.result.stderr
