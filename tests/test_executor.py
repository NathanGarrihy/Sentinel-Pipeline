import hashlib
import sys
import time
from unittest.mock import MagicMock

from sentinel.core.executor import ExecutorProtocol, ToolExecutor
from sentinel.models.execution import ExecutionResult


def _python(code: str) -> list[str]:
    same_newlines = "import sys; sys.stdout.reconfigure(newline='\\n');"  # Windows prints \r\n
    return [sys.executable, "-c", same_newlines + code]


class TestToolExecutor:
    """These run real processes: what matters is what the operating system does."""

    def test_execute_returns_correct_result(self) -> None:
        result = ToolExecutor().execute(_python("print('hello'); import sys; sys.exit(3)"))
        assert result.stdout == "hello\n"
        assert result.exit_code == 3
        assert result.output_hash == hashlib.sha256(b"hello\n").hexdigest()

    def test_arguments_are_not_seen_by_a_shell(self) -> None:
        code = "import sys; print(sys.argv[1])"
        result = ToolExecutor().execute([*_python(code), "$(id); echo x"])
        assert result.stdout == "$(id); echo x\n"

    def test_output_is_kept_byte_for_byte(self) -> None:
        printed = b"a\r\nb\xff\x00"
        code = f"import sys; sys.stdout.buffer.write({printed!r})"
        result = ToolExecutor().execute(_python(code))
        assert result.stdout_bytes == printed
        assert result.output_hash == hashlib.sha256(printed).hexdigest()

    def test_missing_tool_is_a_result_not_an_exception(self) -> None:
        result = ToolExecutor().execute(["__sentinel_nonexistent__"])
        assert result.exit_code == 127
        assert "__sentinel_nonexistent__" in result.stderr

    def test_timeout_kills_the_tool_and_its_children(self) -> None:
        """A child that keeps the output pipe open would otherwise hang the gate."""
        code = (
            "import subprocess, sys; print('partial', flush=True);"
            "subprocess.run([sys.executable, '-c', 'import time; time.sleep(30)'])"
        )
        started = time.monotonic()
        result = ToolExecutor(timeout=1).execute(_python(code))
        assert time.monotonic() - started < 10
        assert result.exit_code == 124
        assert result.stdout == "partial\n"
        assert "killed after 1 seconds" in result.stderr

    def test_one_command_can_have_its_own_limit(self) -> None:
        code = _python("import time; time.sleep(1.5); print('done')")
        assert ToolExecutor(timeout=1).execute(code, timeout=30).stdout == "done\n"
        assert "killed after 1 seconds" in ToolExecutor().execute(code, timeout=1).stderr

    def test_timeout_does_not_wait_for_a_child_that_got_away(self) -> None:
        """The tool is gone, but what it started still holds the output open."""
        code = (
            "import subprocess;"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)'])"
        )
        started = time.monotonic()
        result = ToolExecutor(timeout=1).execute(_python(code))
        assert time.monotonic() - started < 15
        assert result.exit_code == 124
        assert "killed after 1 seconds" in result.stderr

    def test_runs_in_the_given_folder(self, tmp_path) -> None:
        result = ToolExecutor(cwd=tmp_path).execute(_python("import os; print(os.getcwd())"))
        assert result.stdout.strip() == str(tmp_path.resolve())


class TestExecutorProtocol:
    def test_mock_satisfies_protocol(self) -> None:
        mock_executor = MagicMock(spec=ExecutorProtocol)
        mock_executor.execute.return_value = ExecutionResult(
            stdout="mocked", stderr="", exit_code=0, output_hash="aaa"
        )

        result = mock_executor.execute(["test"])
        assert result.stdout == "mocked"

    def test_tool_executor_satisfies_protocol(self) -> None:
        executor: ExecutorProtocol = ToolExecutor()
        assert hasattr(executor, "execute")
