"""Fetching a pasted script URL: through the scan browser's context and egress policy, with
redirects checked hop by hop, and a named reason for each way it can fail."""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from _support import requires_browser


@pytest.fixture(scope="module")
def paste_site():
    class Server(ThreadingHTTPServer):
        daemon_threads = True

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status, body, content_type, headers=()):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            port = self.server.server_address[1]
            if self.path == "/app.js":
                self._send(200, b"var a = 1;\n", "application/javascript")
            elif self.path == "/hop":
                self._send(302, b"", "text/plain", [("Location", "/app.js")])
            elif self.path == "/away":
                self._send(302, b"", "text/plain", [("Location", f"http://localhost:{port}/app.js")])
            elif self.path == "/page":
                self._send(200, b"<!doctype html><html><body>hi</body></html>", "text/html")
            elif self.path == "/sniffed":
                self._send(200, b"\n  <!DOCTYPE html><title>x</title>", "application/javascript")
            elif self.path == "/huge":
                self._send(200, b"/" * (3 * 1024 * 1024), "application/javascript")
            elif self.path == "/hang":
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", "100000")
                self.end_headers()
                self.wfile.write(b"var x;")
                time.sleep(6)
            else:
                self._send(404, b"not found", "text/plain")

    server = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


async def _only_loopback_literal(host):
    return host == "127.0.0.1"


async def _fetch(url, timeout_ms=10000):
    from mandacaru.src.scanner import paste_fetch
    from mandacaru.src.scanner.engine import MandacaruEngine

    engine = MandacaruEngine(task_id="paste-job", host_allowed=_only_loopback_literal)
    return await paste_fetch.fetch(engine, url, timeout_ms=timeout_ms)


def test_html_is_recognised_by_type_or_by_sniffing():
    from mandacaru.src.scanner.paste_fetch import looks_like_html

    assert looks_like_html("text/html; charset=utf-8", b"var a;")
    assert looks_like_html("application/javascript", b"\xef\xbb\xbf  <html><body>")
    assert looks_like_html("", b"<!-- c --><!DOCTYPE html>")
    assert not looks_like_html("application/javascript", b"document.write('<html>')")
    assert not looks_like_html("text/plain", b"x < y")


@requires_browser
@pytest.mark.asyncio
async def test_a_script_url_is_fetched_through_redirects(paste_site):
    outcome = await _fetch(f"{paste_site}/hop")
    assert outcome.error is None
    assert outcome.body == b"var a = 1;\n"
    assert outcome.final_url == f"{paste_site}/app.js"


@requires_browser
@pytest.mark.asyncio
async def test_a_redirect_to_a_disallowed_host_is_blocked(paste_site):
    outcome = await _fetch(f"{paste_site}/away")
    assert outcome.error == "blocked_host"
    assert outcome.body is None


@requires_browser
@pytest.mark.asyncio
async def test_a_404_is_an_http_status(paste_site):
    outcome = await _fetch(f"{paste_site}/missing.js")
    assert (outcome.error, outcome.status) == ("http_status", 404)


@requires_browser
@pytest.mark.asyncio
async def test_an_html_page_is_not_a_script(paste_site):
    assert (await _fetch(f"{paste_site}/page")).error == "not_a_script"
    assert (await _fetch(f"{paste_site}/sniffed")).error == "not_a_script"


@requires_browser
@pytest.mark.asyncio
async def test_a_body_over_2_mib_is_too_large(paste_site):
    assert (await _fetch(f"{paste_site}/huge")).error == "too_large"


@requires_browser
@pytest.mark.asyncio
async def test_a_response_that_never_ends_times_out(paste_site):
    assert (await _fetch(f"{paste_site}/hang", timeout_ms=1500)).error == "timeout"
