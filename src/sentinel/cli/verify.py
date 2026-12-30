from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape

from sentinel.cli.common import err_console, fail, load_policy_or_exit
from sentinel.cli.scan import print_summary
from sentinel.core.executor import ToolExecutor
from sentinel.core.verifier import (
    BundleError,
    check_contents,
    check_signature,
    check_target,
    expired_since,
    read_bundle,
    why_stale,
)
from sentinel.models.pdr import Decision

console = Console()

EXIT_INVALID = 1
EXIT_UNSIGNED = 3
EXIT_GATE_FAILED = 4
EXIT_STALE = 5


def _signer_options(identity: str | None, issuer: str | None, key: Path | None) -> list[str]:
    """Translate "who must have signed" into cosign's options."""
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


def verify(
    ctx: typer.Context,
    bundle: Annotated[Path, typer.Argument(help="Evidence bundle written by `sentinel scan`.")],
    identity: Annotated[
        str | None,
        typer.Option("--identity", help="Exact signer identity, e.g. the workflow's URL and ref."),
    ] = None,
    issuer: Annotated[
        str | None, typer.Option("--issuer", help="OIDC issuer that vouched for the identity.")
    ] = None,
    key: Annotated[
        Path | None, typer.Option("--key", help="Cosign public key, if a key was used to sign.")
    ] = None,
    target: Annotated[
        str | None,
        typer.Option("--target", help="Also check that this folder or file is what was scanned."),
    ] = None,
    max_age: Annotated[
        int | None,
        typer.Option(
            "--max-age",
            min=1,
            max=36_500,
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
    signer_options = _signer_options(identity, issuer, key)
    required_policy = load_policy_or_exit(ctx) if ctx.obj["policy_named"] else None
    try:
        files = read_bundle(bundle)
        contents = check_contents(files)
        if required_policy and required_policy.sha256 != contents.policy_sha256:
            raise BundleError("it was judged by another policy than the one you named")
        if target:
            check_target(contents, target)
        signature = check_signature(files, ToolExecutor(), signer_options)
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
