import hashlib
import os
import signal
import subprocess
from pathlib import Path
from typing import Protocol

from sentinel.models.execution import ExecutionResult

# Exit codes for commands that produced no exit code of their own (shell conventions).
EXIT_TIMEOUT = 124
EXIT_NOT_RUN = 126
EXIT_NOT_FOUND = 127


class ExecutorProtocol(Protocol):
    """Protocol for tool executors, enabling mock injection in tests (Rule A)."""

    def execute(self, command: list[str]) -> ExecutionResult: ...


def make_result(stdout: bytes, stderr: bytes, exit_code: int) -> ExecutionResult:
    """Wrap raw process output. Surrogate escapes keep every byte recoverable."""
    return ExecutionResult(
        stdout=stdout.decode("utf-8", "surrogateescape"),
        stderr=stderr.decode("utf-8", "surrogateescape"),
        exit_code=exit_code,
        output_hash=hashlib.sha256(stdout).hexdigest(),
    )


class ToolExecutor:
    """Runs external tools safely. All subprocess usage is isolated here (Rule A).

    A tool that cannot be started or takes too long is a result like any other, not an
    exception: the caller still has to write it into the evidence bundle.

    Args:
        cwd:     Folder to run in. Scanners read settings files from it, so `sentinel scan`
                 uses one that holds nothing but the policy.
        timeout: Seconds before the tool, and anything it started, is killed.
    """

    def __init__(self, cwd: Path | None = None, timeout: float = 300) -> None:
        self._cwd = cwd
        self._timeout = timeout

    def execute(self, command: list[str]) -> ExecutionResult:
        try:
            process = subprocess.Popen(
                command,
                cwd=self._cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,  # its own process group, so children can be killed too
            )
        except (OSError, ValueError) as exc:
            missing = isinstance(exc, FileNotFoundError)
            code = EXIT_NOT_FOUND if missing else EXIT_NOT_RUN
            return make_result(b"", f"could not start {command[0]}: {exc}".encode(), code)

        try:
            stdout, stderr = process.communicate(timeout=self._timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate()
            stderr += f"\nkilled after {self._timeout:g} seconds".encode()
            return make_result(stdout, stderr, EXIT_TIMEOUT)
        return make_result(stdout, stderr, process.returncode)
