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
    MAX_DAYS,
    Identity,
    Issuer,
    Key,
    err_console,
    fail,
    named_policy_or_exit,
    signer_options,
)
from sentinel.core.admission import AdmissionError, check_image
from sentinel.core.executor import ToolExecutor
from sentinel.core.verifier import BundleError, check_bundle, load_bundle, why_stale
from sentinel.models.pdr import Decision

console = Console()


def admit(
    ctx: typer.Context,
    image: Annotated[
        str, typer.Argument(help="The image to deploy, by digest: NAME@sha256:...")
    ],
    evidence: Annotated[
        Path,
        typer.Option("--evidence", help="Evidence bundle about the code the image is built from."),
    ],
    max_age: Annotated[
        int,
        typer.Option(
            "--max-age",
            min=1,
            max=MAX_DAYS,
            metavar="DAYS",
            help="Refuse evidence that was decided longer ago than this, or that rests on an "
            "acceptance that has expired since.",
        ),
    ],
    identity: Identity = None,
    issuer: Issuer = None,
    key: Key = None,
) -> None:
    """Say whether an image may be deployed.

    Exits 0 only if the signer you name signed three things: the image, the evidence bundle, and
    a statement on the image that names this very bundle. The bundle must also pass everything
    that `verify` checks, and its gate must have let the code through, not too long ago.

    With --policy-from (or --config) before `admit`, the code must also have been judged by
    exactly that policy.

    Otherwise 1: not genuine, or not about this image. 4: the gate said FAIL. 5: too old.
    """
    signer = signer_options(identity, issuer, key)
    if not signer:
        raise fail("say who must have signed: --identity with --issuer, or --key")
    policy = named_policy_or_exit(ctx)
    executor = ToolExecutor()
    try:
        bundle = load_bundle(evidence)
        contents, signature = check_bundle(
            bundle, executor, signer, policy_sha256=policy.sha256 if policy else None
        )
        if signature != "verified":
            raise BundleError("it is not signed")
    except BundleError as e:
        raise _refuse(f"the evidence is not good: {e}", EXIT_INVALID) from None
    if contents.verdict == Decision.FAIL:
        raise _refuse("the evidence is genuine, but the gate said FAIL", EXIT_GATE_FAILED)
    if reason := why_stale(contents, max_age, datetime.now(UTC)):
        raise _refuse(f"the evidence is genuine, but {reason}", EXIT_STALE)
    try:
        statement = check_image(image, bundle, contents, executor, signer)
    except AdmissionError as e:
        raise _refuse(str(e), EXIT_INVALID) from None

    console.print(f"[green]ADMITTED:[/green] {escape(image)}", soft_wrap=True)
    console.print(f"Commit:   {statement.commit}")
    console.print(f"Evidence: {statement.evidence_sha256} (SHA-256)")
    console.print(f"Policy:   {contents.policy_sha256}")
    console.print(f"Decided:  {contents.pdrs[0].timestamp.isoformat()}")
    console.print(f"Gate:     {contents.verdict}")


def _refuse(reason: str, code: int) -> typer.Exit:
    err_console.print(f"[red]REFUSED:[/red] {escape(reason)}", soft_wrap=True)
    return typer.Exit(code=code)
