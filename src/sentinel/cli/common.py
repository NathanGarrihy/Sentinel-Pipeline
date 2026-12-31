"""Shared by the commands."""

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape

from sentinel.core.config import ConfigNotFoundError, ConfigParseError
from sentinel.core.policy import Policy, load_policy
from sentinel.core.preflight import preflight_check

err_console = Console(stderr=True)

# `verify` and `admit` say with these why a genuine or a false bundle is not good enough
EXIT_INVALID = 1
EXIT_UNSIGNED = 3
EXIT_GATE_FAILED = 4
EXIT_STALE = 5

MAX_DAYS = 36_500  # for --max-age

Identity = Annotated[
    str | None,
    typer.Option("--identity", help="Exact signer identity, e.g. the workflow's URL and ref."),
]
Issuer = Annotated[
    str | None, typer.Option("--issuer", help="OIDC issuer that vouched for the identity.")
]
Key = Annotated[
    Path | None, typer.Option("--key", help="Cosign public key, if a key was used to sign.")
]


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


def named_policy_or_exit(ctx: typer.Context) -> Policy | None:
    """Load the policy if a global option names one. The default ./sentinel.yaml doesn't count."""
    return load_policy_or_exit(ctx) if ctx.obj["policy_named"] else None


def signer_options(identity: str | None, issuer: str | None, key: Path | None) -> list[str]:
    """Translate "who must have signed" into cosign's options. Empty if nobody was named."""
    if key and (identity or issuer):
        raise fail("use either --key, or --identity with --issuer")
    if key:
        # Signing with a key does not use the public log, so there is no log entry to check.
        return ["--key", str(key.resolve()), "--insecure-ignore-tlog=true"]
    if bool(identity) != bool(issuer):
        raise fail("--identity and --issuer must be given together")
    if identity and issuer:
        return ["--certificate-identity", identity, "--certificate-oidc-issuer", issuer]
    return []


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
