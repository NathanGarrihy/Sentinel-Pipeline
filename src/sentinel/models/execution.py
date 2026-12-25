from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    """Result of a secure tool execution (Rule A).

    Immutable record containing stdout, stderr, exit code, and SHA-256 hash of stdout.
    Bytes that are not UTF-8 are kept as surrogate escapes, so `stdout_bytes` is exactly
    what the tool printed.
    """

    stdout: str
    stderr: str
    exit_code: int
    output_hash: str  # SHA-256 hex digest of stdout

    @property
    def stdout_bytes(self) -> bytes:
        return self.stdout.encode("utf-8", "surrogateescape")

    @property
    def stderr_bytes(self) -> bytes:
        return self.stderr.encode("utf-8", "surrogateescape")
