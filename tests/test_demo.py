"""The demo app and its image, which the deploy gate lets in or keeps out."""

import re
import runpy
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
DOCKERFILE = (REPO / "demo" / "Dockerfile").read_text(encoding="utf-8")


@pytest.fixture()
def address() -> Iterator[str]:
    app = runpy.run_path(str(REPO / "demo" / "app.py"))
    server = ThreadingHTTPServer(("127.0.0.1", 0), app["Demo"])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_it_answers_what_the_smoke_test_expects(address: str) -> None:
    with urllib.request.urlopen(address + "/", timeout=5) as answer:
        text = answer.read().decode()
    assert f'= "{text.strip()}"' in (REPO / ".github/smoke-test-demo.sh").read_text("utf-8")


def test_there_is_nothing_else(address: str) -> None:
    with pytest.raises(urllib.error.HTTPError, match="404"):
        urllib.request.urlopen(address + "/../app.py", timeout=5)


def test_its_image_has_the_base_of_the_other_one_and_no_root() -> None:
    """One base to keep up to date, not two."""
    main = re.findall(r"^FROM (\S+) AS base$", (REPO / "Dockerfile").read_text("utf-8"), re.M)
    assert re.findall(r"^FROM (\S+)", DOCKERFILE, re.MULTILINE) == main
    assert re.findall(r"^USER (\S+)", DOCKERFILE, re.MULTILINE) == ["65532:65532"]
