from dataclasses import dataclass

from sentinel.core.config import ScannerType
from sentinel.models.execution import ExecutionResult


@dataclass(frozen=True, slots=True)
class ScanResult:
    """The output of running a single scanner tool.

    Handoff type between the orchestrator and the PDR factory.
    Preserves the scanner's identity alongside its raw execution output.

    Attributes:
        scanner_name: Human-readable name from config (e.g. "trivy").
        scanner_type: Category of scan performed (sast, sca, iac, sbom).
        command: The exact command list that was executed — stored for the
            audit trail so the evidence bundle can prove what ran.
        target: The scan target (absolute path or image reference). Stored
            separately from `command` so nobody has to parse it back out.
        result: Raw execution output from the executor.
        database: What the scanner says about its vulnerability database, byte for byte.
            None for a scanner that has none.
    """

    scanner_name: str
    scanner_type: ScannerType
    command: tuple[str, ...]  # exact command that ran — for the audit trail
    target: str             
    result: ExecutionResult
    database: bytes | None = None
