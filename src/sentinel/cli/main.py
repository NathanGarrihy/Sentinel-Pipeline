from pathlib import Path
from typing import Annotated

import typer

from sentinel.cli.admit import admit
from sentinel.cli.common import fail
from sentinel.cli.report import report
from sentinel.cli.scan import scan
from sentinel.cli.statement import statement
from sentinel.cli.verify import verify
from sentinel.cli.verify_env import verify_env
from sentinel.core.policy import CONFIG_NAME

app = typer.Typer(name="sentinel", help="Policy-Enforced Delivery Control Plane")


@app.callback()
def _callback(
    ctx: typer.Context,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to sentinel.yaml (default: ./sentinel.yaml)."),
    ] = None,
    policy_from: Annotated[
        Path | None,
        typer.Option(
            "--policy-from",
            help="Take sentinel.yaml and every rule and VEX file it names from this folder, "
            "which must be outside the scan target. Use it when judging code you don't trust.",
        ),
    ] = None,
    skip_preflight: Annotated[
        bool,
        typer.Option("--skip-preflight", help="Skip tool availability checks."),
    ] = False,
) -> None:
    """Policy-Enforced Delivery Control Plane."""
    if config and policy_from:
        raise fail("--config and --policy-from exclude each other")
    # Each command loads the policy itself: `scan` must first clear the output path, and
    # `verify` needs none unless one is named.
    ctx.obj = {
        "config_path": policy_from / CONFIG_NAME if policy_from else config or Path(CONFIG_NAME),
        "policy_from": policy_from,
        "policy_named": bool(config or policy_from),
        "skip_preflight": skip_preflight,
    }


app.command("scan")(scan)
app.command("verify")(verify)
app.command("report")(report)
app.command("statement")(statement)
app.command("admit")(admit)
app.command("verify-env")(verify_env)

if __name__ == "__main__":
    app()
