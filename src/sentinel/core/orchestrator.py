"""Scanner orchestration for Sentinel.

Handles target injection and sequential execution of all configured scanners.
Each scanner result is collected regardless of exit code — PASS/FAIL decisions
are deferred to the PDR factory (Rule B). A non-zero exit code never aborts the run.
"""

import os
from pathlib import Path

from sentinel.core.config import SentinelConfig
from sentinel.core.executor import EXIT_NOT_RUN, ExecutorProtocol, make_result
from sentinel.models.execution import ExecutionResult
from sentinel.models.scan_result import ScanResult

# Settings files a scanner picks up from the scanned folder with no flag to stop it. Checkov's
# can skip checks and even make it import Python from the folder being judged, so it is not
# started at all. (Trivy and semgrep have flags for this; see sentinel.yaml.)
_UNSAFE_SETTINGS = {"checkov": (".checkov.yaml", ".checkov.yml")}


# What to ask a scanner for the date of its vulnerability data, which its report leaves out.
# It is asked after the scan, because the scan may first fetch newer data.
_DATABASE_QUERIES = {"trivy": ["version", "--format", "json"]}


def has_database(scanner_name: str) -> bool:
    """True if a bundle must say how old this scanner's vulnerability data was."""
    return scanner_name in _DATABASE_QUERIES


def _database_query(command: list[str], scanner_name: str) -> list[str]:
    """The query, for the same database that the scan used."""
    query = [command[0], *_DATABASE_QUERIES[scanner_name]]
    for position, argument in enumerate(command):
        if argument == "--cache-dir":
            query += command[position : position + 2]
        elif argument.startswith("--cache-dir="):
            query.append(argument)
    return query


def inject_target(command: list[str], target: str) -> list[str]:
    """Replace every `{target}` placeholder in a command list with the given target.

    If no placeholder is present the command is returned unchanged, which allows
    scanners that hard-code their own target to still work without error.

    Args:
        command: The scanner command list from config.
        target:  The scan target supplied by the user (path or image reference).

    Returns:
        A new list with `{target}` replaced in every element that contains it.
    """
    return [element.replace("{target}", target) for element in command]


def run_scan(
    config: SentinelConfig,
    target: str,
    executor: ExecutorProtocol,
) -> list[ScanResult]:
    """Execute every scanner defined in config against the given target.

    Scanners are run sequentially. A non-zero exit code is recorded but does
    not stop execution — all configured scanners always run so that the final
    evidence bundle is complete.

    Args:
        config:   Validated SentinelConfig loaded from sentinel.yaml.
        target:   The scan target (directory path or container image reference).
        executor: Any object satisfying ExecutorProtocol (real or mock).

    Returns:
        A list of ScanResult objects, one per scanner, in config order.
    """
    results: list[ScanResult] = []

    for scanner in config.scanners:
        command = inject_target(scanner.command, target)

        execution_result = _refuse(scanner.name, target) or executor.execute(
            command, timeout=scanner.timeout_seconds
        )

        database = None
        if has_database(scanner.name):
            database = executor.execute(_database_query(command, scanner.name)).stdout_bytes

        results.append(
            ScanResult(
                scanner_name=scanner.name,
                scanner_type=scanner.type,
                command=tuple(command),
                target=target,
                result=execution_result,
                database=database,
            )
        )

    return results


def _refuse(scanner_name: str, target: str) -> ExecutionResult | None:
    """A "not run" result if the target would control the scanner, else None."""
    for name in _UNSAFE_SETTINGS.get(scanner_name, ()):
        if os.path.lexists(Path(target) / name):
            message = f"not run: {scanner_name} would obey {name} in the scanned folder"
            return make_result(b"", message.encode(), EXIT_NOT_RUN)
    return None
