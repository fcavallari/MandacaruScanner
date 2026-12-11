"""Fetch the script behind a pasted URL, for an analyst to read with JSDecoder.

It runs in a scan worker, in a browser session of the engine (so through the same egress proxy
and host policy as a scan), from a fresh context's request client. Redirects are followed one hop
at a time, at most ``MAX_REDIRECTS``, and every hop's URL must pass the host policy before it is
requested. A body over ``MAX_BYTES`` (JSDecoder's own limit) is refused: by its announced
Content-Length before it is copied into this process, else by its length after. Playwright's
driver has already read the whole body by then (see ``_get``). A failure has one of the reasons
in ``REASONS``.
"""
import asyncio
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlparse

from .netguard import url_is_allowed

MAX_REDIRECTS = 5
MAX_BYTES = 2 * 1024 * 1024
TIMEOUT_MS = 20_000

BLOCKED_HOST = "blocked_host"
TIMEOUT = "timeout"
HTTP_STATUS = "http_status"
NOT_A_SCRIPT = "not_a_script"
TOO_LARGE = "too_large"
REASONS = (BLOCKED_HOST, TIMEOUT, HTTP_STATUS, NOT_A_SCRIPT, TOO_LARGE)

# A document's start, after a BOM, whitespace and comments: what makes a body an HTML page.
_HTML_START = re.compile(rb"^(?:\xef\xbb\xbf)?(?:\s|<!--.{0,2000}?-->)*<(?:!doctype\s+html|html[\s>]|head[\s>]|body[\s>])",
                         re.IGNORECASE | re.DOTALL)


@dataclass
class FetchOutcome:
    body: Optional[bytes] = None
    final_url: Optional[str] = None
    error: Optional[str] = None
    status: Optional[int] = None


def looks_like_html(content_type: str, body: bytes) -> bool:
    """An HTML document rather than a script: by its type or by how it starts."""
    if (content_type or "").split(";")[0].strip().lower() in ("text/html", "application/xhtml+xml"):
        return True
    return _HTML_START.match(body[:4096]) is not None


async def _get(context, url: str, timeout_ms: int):
    """One request, no redirects followed; returns (status, headers, location, body or None).
    The body is None when the announced length is over the cap (not copied into Python)."""
    response = await context.request.get(url, max_redirects=0, timeout=timeout_ms, fail_on_status_code=False)
    try:
        headers = {k.lower(): v for k, v in (response.headers or {}).items()}
        if 300 <= response.status < 400 and headers.get("location"):
            return response.status, headers, headers["location"], b""
        try:
            length = int(headers.get("content-length") or 0)
        except ValueError:
            length = 0
        # No cap on what the driver reads: request.get() returns only after Playwright's Node
        # driver has buffered the whole body, decompressed (gzip/br/deflate), announced length or
        # not, and APIRequestContext has no size limit or streaming read. The Content-Length check
        # (the wire length) only spares the copy into Python. What bounds the read is the fetch
        # timeout (timeout_ms, which covers the body) and the worker's memory; the compose files
        # set no memory limit on the scan worker.
        body = None if length > MAX_BYTES else await response.body()
        return response.status, headers, None, body
    finally:
        try:
            await response.dispose()
        except Exception:
            pass


async def fetch(engine, url: str, timeout_ms: int = TIMEOUT_MS) -> FetchOutcome:
    """Fetch ``url`` in a browser session of ``engine``. Never raises for the target's behaviour;
    only cancellation and the worker's own time limit propagate."""
    async with engine.browser_session() as (browser, proxy):
        context = await browser.new_context()
        try:
            for _hop in range(MAX_REDIRECTS + 1):
                if urlparse(url).scheme not in ("http", "https") or not await url_is_allowed(url, engine.host_allowed):
                    return FetchOutcome(error=BLOCKED_HOST, final_url=url)
                try:
                    status, headers, location, body = await asyncio.wait_for(
                        _get(context, url, timeout_ms), timeout=timeout_ms / 1000 + 5)
                except asyncio.TimeoutError:
                    return FetchOutcome(error=TIMEOUT, final_url=url)
                except Exception as exc:  # Playwright: refused by the proxy, timed out, reset
                    if proxy.blocked_hosts:
                        return FetchOutcome(error=BLOCKED_HOST, final_url=url)
                    if "timeout" in str(exc).lower():
                        return FetchOutcome(error=TIMEOUT, final_url=url)
                    return FetchOutcome(error=HTTP_STATUS, final_url=url)
                if location is not None:
                    url = urljoin(url, location)
                    continue
                if status >= 400 or status < 200:
                    return FetchOutcome(error=HTTP_STATUS, status=status, final_url=url)
                if body is None or len(body) > MAX_BYTES:
                    return FetchOutcome(error=TOO_LARGE, status=status, final_url=url)
                if looks_like_html(headers.get("content-type", ""), body):
                    return FetchOutcome(error=NOT_A_SCRIPT, status=status, final_url=url)
                return FetchOutcome(body=body, final_url=url, status=status)
            return FetchOutcome(error=HTTP_STATUS, status=status, final_url=url)  # too many redirects
        finally:
            try:
                await context.close()
            except Exception:
                pass
