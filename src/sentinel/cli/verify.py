from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape

from sentinel.cli.common import (
    EXIT_GATE_FAILED,
    EXIT_INVALID,
    EXIT_STALE,
    EXIT_UNSIGNED,
    MAX_DAYS,
    Identity,
    Issuer,
    Key,
    err_console,
    named_policy_or_exit,
    signer_options,
)
from sentinel.cli.scan import print_summary
from sentinel.core.executor import ToolExecutor
from sentinel.core.verifier import (
    BundleError,
    check_bundle,
    expired_since,
    load_bundle,
    why_stale,
)
from sentinel.models.pdr import Decision

console = Console()


def verify(
    ctx: typer.Context,
    bundle: Annotated[Path, typer.Argument(help="Evidence bundle written by `sentinel scan`.")],
    identity: Identity = None,
    issuer: Issuer = None,
    key: Key = None,
    target: Annotated[
        str | None,
        typer.Option("--target", help="Also check that this folder or file is what was scanned."),
    ] = None,
    max_age: Annotated[
        int | None,
        typer.Option(
            "--max-age",
            min=1,
            max=MAX_DAYS,
            metavar="DAYS",
            help="For a deploy: also refuse a bundle that was decided longer ago than this, or "
            "that rests on an acceptance that has expired since.",
        ),
    ] = None,
) -> None:
    """Check a bundle: hashes, decisions, signature.

    With --policy-from (or --config) before `verify`, the bundle must also have been judged
    by exactly that policy.

    Exits 0 only if the bundle is intact, signed by the signer you named, and its gate let
    the release through. 1: not intact, or wrong signature. 3: intact, but unsigned or no
    signer given. 4: genuine, but the gate said FAIL. 5: genuine, but too old for --max-age.
    """
    signer = signer_options(identity, issuer, key)
    policy = named_policy_or_exit(ctx)
    try:
        contents, signature = check_bundle(
            load_bundle(bundle),
            ToolExecutor(),
            signer,
            policy_sha256=policy.sha256 if policy else None,
            target=target,
        )
    except (BundleError, OSError) as e:
        err_console.print(f"[red]REJECTED:[/red] {escape(str(e))}")
        raise typer.Exit(code=EXIT_INVALID) from None

    now = datetime.now(UTC)
    print_summary(list(contents.pdrs))
    first = contents.pdrs[0]
    console.print(f"Input:   {first.input_hash} ({escape(first.input_hash_kind)})")
    console.print(f"Policy:  {contents.policy_sha256}")
    console.print(f"Decided: {first.timestamp.isoformat()}")
    console.print(f"Gate:    {contents.verdict}")

    for risk in expired_since(contents, now.date()):
        err_console.print(f"[yellow]Expired since:[/yellow] {escape(risk)}")

    if signature != "verified":
        why = {
            "unsigned": "the bundle is UNSIGNED",
            "not checked": "the signature was NOT CHECKED (say who signed, see --help)",
        }[signature]
        err_console.print(
            f"[yellow]Consistent, but {why}.[/yellow] Anyone could have written this bundle."
        )
        raise typer.Exit(code=EXIT_UNSIGNED)

    console.print("[green]Signature and contents verified.[/green]")
    if contents.verdict == Decision.FAIL:
        err_console.print("[red]This is a genuine record of a gate that said FAIL.[/red]")
        raise typer.Exit(code=EXIT_GATE_FAILED)
    if max_age and (reason := why_stale(contents, max_age, now)):
        err_console.print(f"[red]Genuine, but not to be relied on now:[/red] {escape(reason)}")
        raise typer.Exit(code=EXIT_STALE)
