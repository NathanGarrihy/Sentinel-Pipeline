from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from sentinel.cli.common import fail
from sentinel.core.statement import make_statement
from sentinel.core.verifier import BundleError, check_contents, load_bundle, unpack


def statement(
    bundle: Annotated[Path, typer.Argument(help="Evidence bundle written by `sentinel scan`.")],
    commit: Annotated[
        str,
        typer.Option(
            "--commit",
            help="Full id of the commit that was scanned, and that the image is built from.",
        ),
    ],
) -> None:
    """Write what to sign about an image that is built from the scanned code.

    It is one line of JSON for `cosign attest --predicate`, and ties the image to this bundle.
    The signature of the bundle is not checked: run `verify` first. Exits 0 if there is a
    statement, whatever the gate said; the statement says that too.
    """
    try:
        data = load_bundle(bundle)
        text = make_statement(data, check_contents(unpack(data)), commit).model_dump_json()
    except BundleError as e:
        raise fail(f"no statement: {e}") from None
    except ValidationError as e:
        wrong = e.errors()[0]
        raise fail(f"no statement: {wrong['loc'][0]} can't be {wrong['input']!r}") from None
    typer.echo(text)
