"""Shared by the commands that need a policy."""

import typer
from rich.console import Console
from rich.markup import escape

from sentinel.core.config import ConfigNotFoundError, ConfigParseError
from sentinel.core.policy import Policy, load_policy
from sentinel.core.preflight import preflight_check

err_console = Console(stderr=True)


def fail(message: str) -> typer.Exit:
    """Print an error and return the exception to raise."""
    err_console.print(f"[red]Error:[/red] {escape(message)}")
    return typer.Exit(code=1)


def load_policy_or_exit(ctx: typer.Context) -> Policy:
    """Load the policy named by the global options."""
    config_path = ctx.obj["config_path"]
    try:
        return load_policy(config_path)
    except ConfigNotFoundError as e:
        raise fail(str(e)) from None
    except (ConfigParseError, OSError) as e:
        raise fail(f"{config_path}: {e}") from None


def policy_or_exit(ctx: typer.Context) -> Policy:
    """Load the policy and check that the tools it needs exist."""
    policy = load_policy_or_exit(ctx)
    if ctx.obj["skip_preflight"]:
        return policy

    result = preflight_check(policy.config)
    for tool in result.missing_optional:
        err_console.print(f"[yellow]Warning:[/yellow] Optional tool not found: {escape(tool)}")
    if not result.passed:
        for tool in result.missing_required:
            err_console.print(f"[red]Missing required tool:[/red] {escape(tool)}")
        err_console.print(
            "\n[red]Pre-flight failed.[/red] Install missing tools or use --skip-preflight."
        )
        raise typer.Exit(code=1)
    return policy
