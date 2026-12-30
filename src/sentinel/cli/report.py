from pathlib import Path
from typing import Annotated

import typer

from sentinel.cli.common import fail
from sentinel.core.report import render
from sentinel.core.verifier import BundleError, check_contents, read_bundle


def report(
    bundle: Annotated[Path, typer.Argument(help="Evidence bundle written by `sentinel scan`.")],
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the report here, not to the screen."),
    ] = None,
) -> None:
    """Write what a bundle says as a readable Markdown report.

    Only a bundle that is intact and adds up gets a report. The signature is not checked:
    that is what `verify` is for. Exits 0 if there is a report, whatever the gate said.
    """
    try:
        text = render(check_contents(read_bundle(bundle)))
        if output:
            output.write_bytes(text.encode())
        else:
            typer.echo(text.encode(), nl=False)
    except (BundleError, OSError) as e:
        raise fail(f"no report: {e}") from None
