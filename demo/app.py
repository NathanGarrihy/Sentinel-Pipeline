"""A tiny web app, so that there is something to deploy. It needs no packages."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8080


class Demo(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        found = self.path == "/"
        body = b"Hello from the Sentinel demo.\n" if found else b"Not found.\n"
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    ThreadingHTTPServer(("", PORT), Demo).serve_forever()
