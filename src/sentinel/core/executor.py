import contextlib
import hashlib
import os
import signal
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol

from sentinel.models.execution import ExecutionResult

# Exit codes for commands that produced no exit code of their own (shell conventions).
EXIT_TIMEOUT = 124
EXIT_NOT_RUN = 126
EXIT_NOT_FOUND = 127

# Seconds to wait for the output of a tool that was killed.
KILL_GRACE = 5


class ExecutorProtocol(Protocol):
    """Protocol for tool executors, enabling mock injection in tests (Rule A)."""

    def execute(self, command: list[str], timeout: float | None = None) -> ExecutionResult: ...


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
        timeout: Seconds before the tool, and anything it started, is killed. `execute` can
                 be given another limit for one command.
        env:     Environment variables for the tool. None means Sentinel's own.
    """

    def __init__(
        self,
        cwd: Path | None = None,
        timeout: float = 300,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._cwd = cwd
        self._timeout = timeout
        self._env = env

    def execute(self, command: list[str], timeout: float | None = None) -> ExecutionResult:
        limit = self._timeout if timeout is None else timeout
        try:
            process = subprocess.Popen(
                command,
                cwd=self._cwd,
                env=self._env,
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
            stdout, stderr = process.communicate(timeout=limit)
        except subprocess.TimeoutExpired:
            _kill_tree(process)
            try:
                stdout, stderr = process.communicate(timeout=KILL_GRACE)
            except subprocess.TimeoutExpired:
                # Something the tool started got away and still holds the output open.
                stdout, stderr = b"", b"output lost: a process the tool started is still running"
            stderr += f"\nkilled after {limit:g} seconds".encode()
            return make_result(stdout, stderr, EXIT_TIMEOUT)
        return make_result(stdout, stderr, process.returncode)


def _kill_tree(process: subprocess.Popen[bytes]) -> None:
    """Kill a tool and what it started. Never raises: a timeout has to become a result."""
    if sys.platform == "win32":
        # Windows has no process groups to kill. taskkill follows parent to child, so it has to
        # run while the tool is alive. The full path keeps PATH from supplying another taskkill.
        taskkill = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", "taskkill.exe")
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(
                [str(taskkill), "/T", "/F", "/PID", str(process.pid)],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=KILL_GRACE, check=False,
            )
        with contextlib.suppress(OSError):
            process.kill()  # in case taskkill could not run
    else:
        with contextlib.suppress(OSError):
            os.killpg(process.pid, signal.SIGKILL)
