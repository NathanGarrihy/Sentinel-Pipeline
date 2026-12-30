import os
import tempfile
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from sentinel.cli.common import err_console, fail, policy_or_exit
from sentinel.core.bundler import BundleResult, build_bundle
from sentinel.core.executor import ToolExecutor
from sentinel.core.hashing import hash_target
from sentinel.core.inventory import take_inventory
from sentinel.core.orchestrator import run_scan, scanner_environment
from sentinel.core.pdr_factory import build_all_pdrs, overall_verdict
from sentinel.models.pdr import Decision, PolicyDecisionRecord

console = Console()

STYLES = {Decision.PASS: "green", Decision.WARNING_ACCEPTED: "yellow", Decision.FAIL: "red"}


def print_summary(pdrs: list[PolicyDecisionRecord]) -> None:
    """Render a Rich table showing each scanner's verdict, and the reason for it."""
    table = Table(title="Policy Decision Summary", show_lines=True)
    table.add_column("Scanner", style="bold")
    table.add_column("Type")
    table.add_column("Decision", justify="center")
    table.add_column("Findings", justify="right")
    table.add_column("Reason")

    for pdr in pdrs:
        style = STYLES[pdr.decision]
        table.add_row(
            pdr.scanner,
            pdr.scanner_type,
            f"[{style}]{pdr.decision}[/{style}]",
            str(pdr.finding_count),
            escape("\n".join([pdr.reason, *(f"Note: {note}" for note in pdr.notes)])),
        )

    console.print(table)


def _print_bundle(bundle: BundleResult) -> None:
    path = escape(str(bundle.path))
    if bundle.signing_status == "signed":
        console.print(f"[green]Bundle signed and written:[/green] {path}")
    elif bundle.signing_status == "skipped":
        console.print(f"[yellow]Bundle written (unsigned, --skip-signing):[/yellow] {path}")
    else:
        err_console.print(f"[red]Bundle written UNSIGNED (signing failed):[/red] {path}")
        err_console.print(f"  Reason: {escape(bundle.signing_error or 'unknown')}")


def _resolve_target(target: str, policy_from: Path | None) -> str:
    """Make a local path absolute, because the scanners run in another folder."""
    if not target.strip() or target.startswith("-"):
        raise fail(f"not a scan target: {target!r}")
    path = Path(target)
    if not path.exists():
        return target  # an image reference; if it is a typo, the scanners will fail on it
    resolved = path.resolve()
    if policy_from and policy_from.resolve().is_relative_to(resolved):
        raise fail("--policy-from is inside the scan target, so the target controls the policy")
    return str(resolved)


def scan(
    ctx: typer.Context,
    target: Annotated[str, typer.Argument(help="Scan target: directory path or image reference.")],
    output: Annotated[
        Path, typer.Option("--output", "-o", help="Destination path for the evidence bundle.")
    ] = Path("evidence.zip"),
    skip_signing: Annotated[
        bool,
        typer.Option("--skip-signing", help="Skip cosign signing (bundle is written unsigned)."),
    ] = False,
    signing_key: Annotated[
        Path | None,
        typer.Option("--signing-key", help="Sign with this cosign private key, not keyless."),
    ] = None,
) -> None:
    """Scan TARGET, decide by policy, and write an evidence bundle.

    Exits 0 if the release may go ahead (PASS or WARNING_ACCEPTED), 1 otherwise.
    """
    # First of all, so that a run that stops early can't leave an older bundle to be
    # mistaken for its own.
    if output.is_file() or output.is_symlink():
        output.unlink()

    policy = policy_or_exit(ctx)
    resolved = _resolve_target(target, ctx.obj["policy_from"])
    console.print(f"[bold]Sentinel[/bold] scanning target: [cyan]{escape(target)}[/cyan]")

    try:
        target_hash = hash_target(resolved)
        inventory = take_inventory(resolved)
    except OSError as e:
        raise fail(f"cannot read the target: {e}") from None

    environment, ignored = scanner_environment(os.environ)
    if ignored:
        err_console.print(
            "[yellow]Warning:[/yellow] not passed on to the scanners: "
            f"{escape(', '.join(ignored))}. "
            "Put such settings in the scanner's command, so that they are on the record."
        )

    # The scanners run in a folder that holds only the policy, so settings files in the
    # scanned code (.trivyignore, trivy.yaml, ...) are not in their working directory.
    with tempfile.TemporaryDirectory(prefix="sentinel-") as folder:
        policy.write_to(Path(folder))
        results = run_scan(
            policy.config, resolved, ToolExecutor(cwd=Path(folder), env=environment)
        )

    try:
        unchanged = hash_target(resolved) == target_hash
    except OSError:
        unchanged = False
    if not unchanged:
        raise fail(
            "the target changed during the scan, so no record could say what was scanned. "
            "No bundle was written"
        )

    pdrs = build_all_pdrs(results, policy, target_hash, inventory)

    # The bundle is always written — even when scanners fail — so auditors have a
    # complete record of what ran and what was decided.
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        bundle = build_bundle(
            results, pdrs, policy, inventory, ToolExecutor(), output, skip_signing, signing_key
        )
    except OSError as e:
        raise fail(f"cannot write the bundle: {e}") from None

    print_summary(pdrs)
    _print_bundle(bundle)

    verdict = overall_verdict(policy, pdrs)
    console.print(f"Gate: [{STYLES[verdict]}]{verdict}[/{STYLES[verdict]}]")
    if verdict == Decision.FAIL:
        required = {scanner.name for scanner in policy.config.scanners if scanner.required}
        failed = [p.scanner for p in pdrs if p.decision == Decision.FAIL and p.scanner in required]
        err_console.print(
            f"[red]Policy failed.[/red] Required scanner(s) produced FAIL PDR: {', '.join(failed)}"
        )

    # An unexpected signing failure (not an intentional --skip-signing) is also fatal
    if verdict == Decision.FAIL or bundle.signing_status == "failed":
        raise typer.Exit(code=1)
