from datetime import UTC, datetime

import typer
from rich.console import Console

from sentinel.cli.common import policy_or_exit
from sentinel.core.executor import ToolExecutor
from sentinel.models.pdr import PDR_SCHEMA_VERSION, Decision, PolicyDecisionRecord

console = Console()


def verify_env(ctx: typer.Context) -> None:
    """Check that the policy loads and tools can be run, and print a sample PDR."""
    policy = policy_or_exit(ctx)
    command = ["echo", "Sentinel Ready"]
    result = ToolExecutor().execute(command)
    works = result.exit_code == 0 and result.stdout.strip() == "Sentinel Ready"

    pdr = PolicyDecisionRecord(
        schema_version=PDR_SCHEMA_VERSION,
        scanner="verify-env",
        scanner_type="none",
        tool_version=None,
        command=tuple(command),
        exit_code=result.exit_code,
        database_date=None,
        target="",
        input_hash=result.output_hash,
        input_hash_kind="command-output",
        policy_version=policy.config.policy_version,
        policy_sha256=policy.sha256,
        evidence_path="stdout://verify-env",
        evidence_sha256=result.output_hash,
        decision=Decision.PASS if works else Decision.FAIL,
        reason="Environment check only: a command was run, nothing was scanned.",
        finding_count=0,
        over_threshold=(),
        accepted=(),
        notes=(),
        timestamp=datetime.now(UTC),
    )

    console.print_json(pdr.model_dump_json())
    raise typer.Exit(code=0 if works else 1)
