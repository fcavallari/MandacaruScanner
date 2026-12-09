"""Tool 4: the add-to-cart → cart → checkout flow in headless Chromium, recorded over CDP.

The only tool that needs no indicator: it sees the socket and the code that ran, however the
injector was stored. ``capture(root)`` fills a cart (``cartflow``, the context's own request API,
so the pages then load with that cart), then opens the cart page and the checkout page, each in a
new page of that context, and records on a CDP session of each page:

* every request (``Network.requestWillBeSent``) with its initiator: type, URL, line and column,
  and the full stack with its async parents (``Debugger.setAsyncCallStackDepth``), redirects,
  status and the headers that matter (cache-control, CORS, content-type);
* the body of every document, fetched explicitly with ``Network.getResponseBody`` when it finishes
  loading (Playwright's response body is the fallback), and of every script, saved with SHA-256.
  Each page is opened in a new tab and the cache is off, so a prefetch or prerender made by an
  earlier page (the cart page prefetching /checkout/, which left DevTools and HAR exports empty in
  the field case) can't stand in for the navigation;
* every WebSocket (``Network.webSocketCreated``): URL, initiator stack, handshake status and every
  frame with direction, opcode, size and SHA-256 (payloads saved as evidence);
* code built at runtime (``Debugger.scriptParsed`` in the page's main world: ``eval``,
  ``new Function``, ``blob:`` and ``data:`` scripts, inserted inline scripts) with the stack that
  built it and its source; scripts requested after the load event by a script (an inserted
  ``<script src>``) are marked ``after_load``.

These come from CDP rather than from page-side hooks on ``eval`` or ``appendChild``: the page can't
see, unhook or forge them, and nothing is injected into its world.

``build_report`` turns the record into findings: the documents' inline scripts (as tool 3), every
WebSocket, every request from the page to a host outside the allowlist, and runtime code that
scores. Each socket or request finding carries ``chain``: document line → script → … → socket or
request → executed code, every node with its URL, line, column, SHA-256 and saved evidence. A frame
is linked to executed code when its payload, or a long string inside its JSON, is found in a
runtime script's source (``new Function`` wraps the body, so this is a containment check).

Safety: page code runs only in the scanner's sandboxed Chromium behind its egress proxy (the
launch-level SOCKS proxy enforces the egress policy for sockets too). Nothing is typed, clicked or
submitted; WooCommerce's order routes are aborted at the context in any case. The record is
bounded (``MAX_*``) and everything in it is cut.
"""
import asyncio
import base64
import json
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from playwright.async_api import Error as PlaywrightError

from ..scanner.engine import MandacaruEngine
from ..scanner.netguard import HostCheck
from ..scanner.site_identity import host_of, same_domain
from .cartflow import DEFAULT_RATE_LIMIT_S, SiteFetcher, fill_cart, ua_for
from .heuristics import analyze, frame_reasons, header_reasons, host_allowed
from .layers import line_col
from .rendered import analyze_pages
from .report import LOW_SCORE, EvidenceStore, clip, make_finding, sha256_hex

MAX_REQUESTS = 3000
MAX_FRAMES_PER_SOCKET = 500
MAX_SOCKETS = 50
MAX_SCRIPTS = 2000
MAX_RUNTIME_SOURCES = 200
MAX_SOURCE_CHARS = 10_000_000
MAX_BODIES = 400
MAX_BODY_BYTES_TOTAL = 200_000_000
MAX_STACK_FRAMES = 20
MAX_ASYNC_PARENTS = 10
MAX_CHAIN = 12
LINK_SAMPLE_CHARS = 1000
MIN_LINK_CHARS = 200
NAV_TIMEOUT_MS = 45_000
LOAD_EVENT_SLACK_S = 0.002  # CDP's load timestamp and the navigation timing's clock are read apart
SETTLE_S = 10.0
DWELL_S = 15.0
ORDER_ROUTE_RE = re.compile(r"wc-ajax=checkout(?:&|$)|/wc/store/v1/checkout(?:[/?]|$)|rest_route=(?:/|%2F)wc(?:/|%2F)"
                            r"store(?:/|%2F)v1(?:/|%2F)checkout", re.IGNORECASE)
_RUNTIME_SCHEMES = ("blob:", "data:")


def _frame(frame: Dict[str, Any]) -> Dict[str, Any]:
    line = frame.get("lineNumber")
    column = frame.get("columnNumber")
    return {"function": clip(frame.get("functionName") or "", 100), "url": clip(frame.get("url") or "", 500),
            "script_id": str(frame.get("scriptId") or ""),
            "line": line + 1 if isinstance(line, int) else None,
            "column": column + 1 if isinstance(column, int) else None}


def simplify_stack(stack: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """A CDP ``Runtime.StackTrace`` as ``{"frames", "async": [{"description", "frames"}]}``, bounded."""
    out: Dict[str, Any] = {"frames": [], "async": []}
    if not isinstance(stack, dict):
        return out
    out["frames"] = [_frame(f) for f in (stack.get("callFrames") or [])[:MAX_STACK_FRAMES] if isinstance(f, dict)]
    parent = stack.get("parent")
    while isinstance(parent, dict) and len(out["async"]) < MAX_ASYNC_PARENTS:
        out["async"].append({"description": clip(parent.get("description") or "", 60),
                             "frames": [_frame(f) for f in (parent.get("callFrames") or [])[:MAX_STACK_FRAMES]
                                        if isinstance(f, dict)]})
        parent = parent.get("parent")
    return out


def simplify_initiator(initiator: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    initiator = initiator if isinstance(initiator, dict) else {}
    line = initiator.get("lineNumber")
    column = initiator.get("columnNumber")
    return {"type": initiator.get("type") or "", "url": clip(initiator.get("url") or "", 500),
            "line": int(line) + 1 if isinstance(line, (int, float)) else None,
            "column": int(column) + 1 if isinstance(column, (int, float)) else None,
            "stack": simplify_stack(initiator.get("stack")),
            "request_id": initiator.get("requestId")}


def top_frame(initiator: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The innermost frame that names a script: the stack's, then its async parents', then the
    initiator's own URL and position (a parser-inserted resource)."""
    stack = initiator.get("stack") or {}
    for frames in [stack.get("frames") or []] + [p.get("frames") or [] for p in stack.get("async") or []]:
        for frame in frames:
            if frame.get("url") or frame.get("script_id"):
                return frame
    if initiator.get("url"):
        return {"url": initiator["url"], "line": initiator.get("line"), "column": initiator.get("column"),
                "script_id": "", "function": ""}
    return None


class CdpRecorder:
    """Everything ``capture`` records for one page, from a CDP session of that page."""

    def __init__(self, evidence: EvidenceStore, label: str) -> None:
        self.evidence = evidence
        self.label = label
        self.requests: Dict[str, Dict[str, Any]] = {}
        self.order: List[str] = []
        self.sockets: Dict[str, Dict[str, Any]] = {}
        self.scripts: Dict[str, Dict[str, Any]] = {}
        self.default_contexts: Set[int] = set()
        self.other_contexts: Set[int] = set()
        self.load_ts: Optional[float] = None
        self.load_duration_s: Optional[float] = None
        self.load_start_ts: Optional[float] = None
        self.closed = False
        self.dropped = {"requests": 0, "frames": 0, "sockets": 0, "scripts": 0, "bodies": 0, "sources": 0}
        self._tasks: List["asyncio.Future[Any]"] = []
        self._bodies = 0
        self._body_bytes = 0
        self._sources = 0
        self.cdp: Any = None

    # ---------- wiring

    async def attach(self, cdp: Any) -> None:
        self.cdp = cdp
        handlers = {
            "Network.requestWillBeSent": self._on_request, "Network.responseReceived": self._on_response,
            "Network.loadingFinished": self._on_finished, "Network.loadingFailed": self._on_failed,
            "Network.webSocketCreated": self._on_socket, "Network.webSocketHandshakeResponseReceived": self._on_handshake,
            "Network.webSocketFrameSent": lambda e: self._on_frame(e, "sent"),
            "Network.webSocketFrameReceived": lambda e: self._on_frame(e, "received"),
            "Network.webSocketClosed": self._on_socket_closed, "Runtime.executionContextCreated": self._on_context,
            "Debugger.scriptParsed": self._on_script, "Debugger.paused": self._on_paused,
            "Page.loadEventFired": self._on_load,
        }
        for name, handler in handlers.items():
            cdp.on(name, handler)
        await cdp.send("Runtime.enable")
        await cdp.send("Page.enable")
        await cdp.send("Network.enable", {"maxTotalBufferSize": 200_000_000, "maxResourceBufferSize": 50_000_000})
        await cdp.send("Network.setCacheDisabled", {"cacheDisabled": True})
        try:
            await cdp.send("Network.setBypassServiceWorker", {"bypass": True})
        except PlaywrightError:
            pass
        await cdp.send("Debugger.enable", {"maxScriptsCacheSize": 100_000_000})
        await cdp.send("Debugger.setAsyncCallStackDepth", {"maxDepth": 32})
        await cdp.send("Debugger.setBreakpointsActive", {"active": False})
        await cdp.send("Debugger.setSkipAllPauses", {"skip": True})

    def _spawn(self, coro: Any) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:  # events fed by hand, outside a capture
            loop = None
        if self.closed or loop is None:  # nothing would await it
            coro.close()
            return
        self._tasks.append(loop.create_task(coro))

    async def drain(self, timeout: float = 20.0) -> None:
        deadline = time.monotonic() + timeout
        while self._tasks and time.monotonic() < deadline:
            pending = [t for t in self._tasks if not t.done()]
            if not pending:
                break
            await asyncio.wait(pending, timeout=max(0.1, deadline - time.monotonic()))
        for task in self._tasks:
            if not task.done():
                task.cancel()

    # ---------- network

    def _on_load(self, event: Dict[str, Any]) -> None:
        if self.load_ts is None:
            self.load_ts = event.get("timestamp")

    def _on_request(self, event: Dict[str, Any]) -> None:
        rid = str(event.get("requestId") or "")
        request = event.get("request") or {}
        existing = self.requests.get(rid)
        if existing is not None:  # a redirect: same id, new URL
            redirect = event.get("redirectResponse") or {}
            existing["redirects"].append({"url": existing["url"], "status": redirect.get("status")})
            existing["url"] = clip(request.get("url") or "", 2000)
            return
        if len(self.requests) >= MAX_REQUESTS:
            self.dropped["requests"] += 1
            return
        initiator = simplify_initiator(event.get("initiator"))
        ts = event.get("timestamp")
        self.requests[rid] = {
            "id": rid, "url": clip(request.get("url") or "", 2000), "method": request.get("method"),
            "type": event.get("type") or "", "frame_id": event.get("frameId"),
            "document_url": clip(event.get("documentURL") or "", 500), "initiator": initiator,
            "timestamp": ts, "wall_time": event.get("wallTime"), "redirects": [], "response": None,
            "body": None, "failed": None, "has_post_data": bool(request.get("hasPostData")),
            "after_load": False,  # set by finalize(): the load event can reach us after its listeners' requests
        }
        self.order.append(rid)

    async def read_load_duration(self) -> None:
        """How long the window's load event ran (``loadEventEnd - loadEventStart``), read in a fresh
        isolated world, where the page's scripts can't redefine ``performance``. CDP's
        ``Page.loadEventFired`` arrives once the load listeners have returned, so the requests they
        made (an inserted ``<script src>`` waiting for ``window.onload``, as the field case's
        injector did) carry earlier timestamps; this moves the line back to where the event began."""
        try:
            tree = await self.cdp.send("Page.getFrameTree")
            frame_id = ((tree or {}).get("frameTree") or {}).get("frame", {}).get("id")
            if not frame_id:
                return
            world = await self.cdp.send("Page.createIsolatedWorld", {"frameId": frame_id, "worldName": "mandacaru-timing"})
            context = world.get("executionContextId") if isinstance(world, dict) else None
            if not isinstance(context, int):
                return
            expression = ("(function(){var n=performance.getEntriesByType('navigation')[0];"
                          "return n ? [n.loadEventStart, n.loadEventEnd] : null;})()")
            out = await self.cdp.send("Runtime.evaluate", {"expression": expression, "contextId": context,
                                                            "returnByValue": True})
        except PlaywrightError:
            return
        value = (out or {}).get("result", {}).get("value") if isinstance(out, dict) else None
        if (isinstance(value, list) and len(value) == 2 and all(isinstance(v, (int, float)) for v in value)
                and 0 < value[0] <= value[1] and value[1] - value[0] < 600_000):
            self.load_duration_s = (value[1] - value[0]) / 1000.0

    def finalize(self) -> None:
        """Marks the requests made from the load event on."""
        start = None
        if self.load_ts is not None:
            start = self.load_ts - (self.load_duration_s or 0.0) - LOAD_EVENT_SLACK_S
        self.load_start_ts = start
        for record in self.requests.values():
            ts = record.get("timestamp")
            record["after_load"] = bool(start is not None and isinstance(ts, (int, float)) and ts >= start)

    def _on_response(self, event: Dict[str, Any]) -> None:
        record = self.requests.get(str(event.get("requestId") or ""))
        if record is None:
            return
        response = event.get("response") or {}
        headers = {str(k).lower(): clip(v, 500) for k, v in (response.get("headers") or {}).items()}
        keep = {k: headers[k] for k in ("cache-control", "access-control-allow-origin", "content-type", "server",
                                        "last-modified", "content-length", "location") if k in headers}
        record["response"] = {"status": response.get("status"), "mime_type": response.get("mimeType"),
                              "remote_ip": response.get("remoteIPAddress"), "headers": keep,
                              "from_prefetch_cache": bool(response.get("fromPrefetchCache")),
                              "from_disk_cache": bool(response.get("fromDiskCache"))}

    def _on_finished(self, event: Dict[str, Any]) -> None:
        rid = str(event.get("requestId") or "")
        record = self.requests.get(rid)
        if record is None or record["type"] not in ("Document", "Script"):
            return
        if self._bodies >= MAX_BODIES or self._body_bytes >= MAX_BODY_BYTES_TOTAL:
            self.dropped["bodies"] += 1
            return
        self._bodies += 1
        self._spawn(self._fetch_body(rid))

    async def _fetch_body(self, rid: str) -> None:
        record = self.requests[rid]
        try:
            got = await self.cdp.send("Network.getResponseBody", {"requestId": rid})
        except PlaywrightError as exc:
            record["body_error"] = clip(str(exc), 200)
            return
        raw = base64.b64decode(got.get("body") or "") if got.get("base64Encoded") else (got.get("body") or "").encode(
            "utf-8", "surrogatepass")
        self._body_bytes += len(raw)
        self.set_body(rid, raw)

    def set_body(self, rid: str, raw: bytes) -> None:
        record = self.requests[rid]
        label = "{}-{}-{}".format(self.label, record["type"].lower(), host_of(record["url"]) or "x")
        record["body"] = self.evidence.save(label, raw)
        record["text"] = raw.decode("utf-8", "replace")

    def _on_failed(self, event: Dict[str, Any]) -> None:
        record = self.requests.get(str(event.get("requestId") or ""))
        if record is not None:
            record["failed"] = clip(event.get("errorText") or "failed", 200)

    # ---------- sockets

    def _on_socket(self, event: Dict[str, Any]) -> None:
        if len(self.sockets) >= MAX_SOCKETS:
            self.dropped["sockets"] += 1
            return
        rid = str(event.get("requestId") or "")
        self.sockets[rid] = {"id": rid, "url": clip(event.get("url") or "", 2000),
                             "initiator": simplify_initiator(event.get("initiator")), "handshake_status": None,
                             "frames": [], "closed": False}

    def _on_handshake(self, event: Dict[str, Any]) -> None:
        socket = self.sockets.get(str(event.get("requestId") or ""))
        if socket is not None:
            socket["handshake_status"] = (event.get("response") or {}).get("status")

    def _on_frame(self, event: Dict[str, Any], direction: str) -> None:
        socket = self.sockets.get(str(event.get("requestId") or ""))
        if socket is None:
            return
        if len(socket["frames"]) >= MAX_FRAMES_PER_SOCKET:
            self.dropped["frames"] += 1
            return
        response = event.get("response") or {}
        opcode = response.get("opcode")
        payload = response.get("payloadData") or ""
        raw = base64.b64decode(payload) if opcode == 2 else payload.encode("utf-8", "surrogatepass")
        index = len(socket["frames"])
        entry = self.evidence.save("{}-ws-{}-{}-{}".format(self.label, host_of(socket["url"]) or "x", index, direction), raw)
        socket["frames"].append({"index": index, "direction": direction, "opcode": opcode, "size": len(raw),
                                 "sha256": entry["sha256"], "evidence": entry, "timestamp": event.get("timestamp"),
                                 "text": raw.decode("utf-8", "replace") if opcode != 2 else ""})

    def _on_socket_closed(self, event: Dict[str, Any]) -> None:
        socket = self.sockets.get(str(event.get("requestId") or ""))
        if socket is not None:
            socket["closed"] = True

    # ---------- runtime code

    def _on_context(self, event: Dict[str, Any]) -> None:
        context = event.get("context") or {}
        aux = context.get("auxData") or {}
        if aux.get("isDefault"):
            self.default_contexts.add(context.get("id"))
        else:
            self.other_contexts.add(context.get("id"))

    def _on_paused(self, _event: Dict[str, Any]) -> None:
        self._spawn(self._resume())

    async def _resume(self) -> None:
        try:
            await self.cdp.send("Debugger.resume")
        except PlaywrightError:
            pass

    def _on_script(self, event: Dict[str, Any]) -> None:
        context = event.get("executionContextId")
        if context in self.other_contexts or (self.default_contexts and context not in self.default_contexts):
            return  # an isolated world: Playwright's utility script, not the page's code
        if len(self.scripts) >= MAX_SCRIPTS:
            self.dropped["scripts"] += 1
            return
        sid = str(event.get("scriptId") or "")
        url = event.get("url") or ""
        stack = simplify_stack(event.get("stackTrace"))
        if not url:
            kind = "eval_or_function"
        elif url.startswith("blob:"):
            kind = "blob"
        elif url.startswith("data:"):
            kind = "data"
        elif stack["frames"]:
            kind = "inserted"
        else:
            kind = "network_or_inline"
        record = {"id": sid, "url": clip(url, 2000), "kind": kind, "hash": event.get("hash"),
                  "length": event.get("length"), "start_line": (event.get("startLine") or 0) + 1,
                  "start_column": (event.get("startColumn") or 0) + 1, "stack": stack,
                  "embedder": clip(event.get("embedderName") or "", 500), "source": None, "text": None}
        self.scripts[sid] = record
        if kind in ("eval_or_function", "blob", "data", "inserted"):
            if self._sources >= MAX_RUNTIME_SOURCES or (event.get("length") or 0) > MAX_SOURCE_CHARS:
                self.dropped["sources"] += 1
                return
            self._sources += 1
            self._spawn(self._fetch_source(sid))

    async def _fetch_source(self, sid: str) -> None:
        try:
            got = await self.cdp.send("Debugger.getScriptSource", {"scriptId": sid})
        except PlaywrightError as exc:
            self.scripts[sid]["source_error"] = clip(str(exc), 200)
            return
        text = (got.get("scriptSource") or "")[:MAX_SOURCE_CHARS]
        record = self.scripts[sid]
        record["text"] = text
        record["source"] = self.evidence.save("{}-runtime-{}-{}".format(self.label, record["kind"], sid), text)

    # ---------- export

    def export(self) -> Dict[str, Any]:
        """The record without the bodies' text (evidence entries only)."""
        def strip(record: Dict[str, Any]) -> Dict[str, Any]:
            return {k: v for k, v in record.items() if k != "text"}
        return {
            "requests": [strip(self.requests[r]) for r in self.order],
            "sockets": [dict(s, frames=[strip(f) for f in s["frames"]]) for s in self.sockets.values()],
            "runtime_scripts": [strip(s) for s in self.scripts.values()
                                if s["kind"] in ("eval_or_function", "blob", "data", "inserted")],
            "dropped": self.dropped,
        }


# ---------- analysis


def _json_strings(node: Any, out: List[str], depth: int = 0) -> None:
    if depth > 20 or len(out) > 50:
        return
    if isinstance(node, str):
        if len(node) >= MIN_LINK_CHARS:
            out.append(node)
    elif isinstance(node, dict):
        for value in node.values():
            _json_strings(value, out, depth + 1)
    elif isinstance(node, list):
        for value in node:
            _json_strings(value, out, depth + 1)


def frame_candidates(text: str) -> List[str]:
    """The payload itself and every long string inside it when it is JSON."""
    out = [text] if len(text) >= MIN_LINK_CHARS else []
    try:
        doc = json.loads(text) if text[:1] in ("{", "[") else None
    except ValueError:
        doc = None
    if doc is not None:
        _json_strings(doc, out)
    return out


def link_frames(recorder: CdpRecorder) -> List[Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]]:
    """``(socket, frame, runtime script)`` for every received frame whose code ran."""
    runtime = [s for s in recorder.scripts.values() if s.get("text")]
    links = []
    for socket in recorder.sockets.values():
        for frame in socket["frames"]:
            if frame["direction"] != "received" or not frame.get("text"):
                continue
            for candidate in frame_candidates(frame["text"]):
                sample = candidate.strip()[:LINK_SAMPLE_CHARS]
                if len(sample) < MIN_LINK_CHARS // 2:
                    continue
                hit = next((s for s in runtime if sample in s["text"]), None)
                if hit is not None:
                    links.append((socket, frame, hit))
                    break
    return links


class Chains:
    def __init__(self, recorders: Sequence[CdpRecorder]) -> None:
        self.by_url: Dict[str, Dict[str, Any]] = {}
        self.by_script: Dict[str, Dict[str, Any]] = {}
        for recorder in recorders:
            for record in recorder.requests.values():
                if record["type"] in ("Document", "Script") and record["url"] not in self.by_url:
                    self.by_url[record["url"]] = record
            for sid, script in recorder.scripts.items():
                self.by_script[sid] = script

    def node_for(self, frame: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        """The node for a stack frame and the initiator to continue from (None at a document)."""
        url = frame.get("url") or ""
        script = self.by_script.get(frame.get("script_id") or "")
        if script is not None and script["kind"] in ("eval_or_function", "blob", "data", "inserted") and (
                not url or url == script["url"]):
            node = {"kind": "runtime_code", "runtime_kind": script["kind"], "url": script["url"] or "(eval)",
                    "line": frame.get("line"), "column": frame.get("column"),
                    "sha256": (script.get("source") or {}).get("sha256"), "evidence": script.get("source")}
            stack = script.get("stack") or {}
            return node, ({"type": "script", "stack": stack} if stack.get("frames") or stack.get("async") else None)
        request = self.by_url.get(url)
        body = (request or {}).get("body") or {}
        if request is not None and request["type"] == "Document":
            return {"kind": "document", "url": url, "line": frame.get("line"), "column": frame.get("column"),
                    "sha256": body.get("sha256"), "evidence": body or None}, None
        node = {"kind": "script", "url": url, "line": frame.get("line"), "column": frame.get("column"),
                "sha256": body.get("sha256"), "evidence": body or None}
        return node, (request or {}).get("initiator")

    def chain(self, initiator: Dict[str, Any]) -> List[Dict[str, Any]]:
        """From the outermost (a document, normally) to the code that made the request."""
        nodes: List[Dict[str, Any]] = []
        seen: Set[Tuple[str, Any, Any]] = set()
        current: Optional[Dict[str, Any]] = initiator
        while current is not None and len(nodes) < MAX_CHAIN:
            frame = top_frame(current)
            if frame is None:
                break
            key = (frame.get("url") or frame.get("script_id") or "", frame.get("line"), frame.get("column"))
            if key in seen:
                break
            seen.add(key)
            node, current = self.node_for(frame)
            nodes.insert(0, node)
        return nodes


def _code_reasons(text: Optional[str], page_kind: str, site_host: str, src: Optional[str],
                  allow: Sequence[str]) -> Dict[str, Any]:
    return analyze(text or "", page_kind=page_kind, site_host=site_host, src=src, allow=allow)


def _merge(*groups: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    ids: Set[str] = set()
    for group in groups:
        for reason in group:
            if reason["id"] not in ids:
                ids.add(reason["id"])
                out.append(reason)
    return out


def _chain_reasons(chain: List[Dict[str, Any]], texts: Dict[str, str], page_kind: str, site_host: str,
                   allow: Sequence[str]) -> List[Dict[str, Any]]:
    reasons: List[Dict[str, Any]] = []
    for node in chain:
        if node["kind"] == "script" and node.get("url") in texts:
            reasons = _merge(reasons, _code_reasons(texts[node["url"]], page_kind, site_host, node["url"], allow)["reasons"])
    return reasons


def build_report(pages: Dict[str, Dict[str, Any]], site_host: str, allow: Sequence[str] = (),
                 min_score: int = LOW_SCORE) -> List[Dict[str, Any]]:
    """Findings from the recorders of each page: ``pages`` is ``{kind: {"recorder", "url"}}``."""
    allow = list(allow)
    findings: List[Dict[str, Any]] = []
    recorders = [p["recorder"] for p in pages.values()]
    chains = Chains(recorders)
    texts = {r["url"]: r["text"] for rec in recorders for r in rec.requests.values()
             if r.get("text") is not None and r["type"] == "Script"}
    for kind, page in pages.items():
        recorder: CdpRecorder = page["recorder"]
        document = next((r for r in recorder.requests.values() if r["type"] == "Document" and r.get("text") is not None),
                        None)
        if document is not None:
            static = analyze_pages({kind: {"url": document["url"], "html": document["text"],
                                           "evidence": document.get("body")}}, site_host, allow, "dynamic")
            for finding in static["findings"]:
                finding["tool"] = "dynamic_capture"
                findings.append(finding)
        links = link_frames(recorder)
        executed = {(id(s), f["index"]): script for s, f, script in links}
        for socket in recorder.sockets.values():
            chain = chains.chain(socket["initiator"])
            host = host_of(socket["url"])
            reasons = [{"id": "websocket_opened", "weight": 1, "reason": "the page opened a WebSocket to " + host}]
            if not host_allowed(host, site_host, allow):
                reasons.append({"id": "offsite_websocket_on_" + kind.replace("-", "_"), "weight": 3,
                                "reason": "{} page opened a WebSocket to a host outside the allowlist: {}".format(kind, host)})
            frames = []
            for frame in socket["frames"]:
                ran = executed.get((id(socket), frame["index"]))
                reasons = _merge(reasons, frame_reasons(frame.get("text") or "", ran is not None))
                frames.append({k: v for k, v in frame.items() if k != "text"})
            node = {"kind": "websocket", "url": socket["url"], "handshake_status": socket["handshake_status"],
                    "frames": [{"direction": f["direction"], "size": f["size"], "sha256": f["sha256"]} for f in frames][:50]}
            tail = []
            for (sock_id, index), script in executed.items():
                if sock_id == id(socket):
                    caller = top_frame({"stack": script.get("stack") or {}}) or {}
                    tail.append({"kind": "executed_code", "runtime_kind": script["kind"], "url": script["url"] or "(eval)",
                                 "from_frame": index, "called_from": caller.get("url"), "line": caller.get("line"),
                                 "column": caller.get("column"), "sha256": (script.get("source") or {}).get("sha256"),
                                 "evidence": script.get("source")})
                    reasons = _merge(reasons, _code_reasons(script.get("text"), kind, site_host, None, allow)["reasons"])
            reasons = _merge(reasons, _chain_reasons(chain, texts, kind, site_host, allow))
            full_chain = chain + [node] + tail
            findings.append(make_finding(
                "dynamic_capture", {"kind": "url", "url": socket["url"], "page": kind, "page_url": page.get("url")},
                heuristics=reasons, decoded=socket["url"], title="WebSocket from the {} page".format(kind),
                evidence=[f["evidence"] for f in frames][:20] + [n["evidence"] for n in full_chain if n.get("evidence")],
                chain=full_chain, frames=frames, priority=kind, hosts=[host]))
        for record in recorder.requests.values():
            if record["type"] == "Document" or record["url"].startswith(_RUNTIME_SCHEMES):
                continue
            host = host_of(record["url"])
            if not host or host_allowed(host, site_host, allow):
                continue
            response = record.get("response") or {}
            reasons = [{"id": "offsite_request_on_" + kind.replace("-", "_"), "weight": 3 if kind in ("checkout", "cart") else 1,
                        "reason": "{} page requested {} from a host outside the allowlist: {}".format(
                            kind, record["type"] or "a resource", host)}]
            reasons += header_reasons(response.get("headers") or {}, not same_domain(host, site_host))
            if record.get("text"):
                reasons = _merge(reasons, _code_reasons(record["text"], kind, site_host, record["url"], allow)["reasons"])
            chain = chains.chain(record["initiator"])
            node = {"kind": "request", "url": record["url"], "type": record["type"], "method": record["method"],
                    "status": response.get("status"), "after_load": record["after_load"],
                    "sha256": (record.get("body") or {}).get("sha256"), "evidence": record.get("body")}
            reasons = _merge(reasons, _chain_reasons(chain, texts, kind, site_host, allow))
            score = sum(r["weight"] for r in reasons)
            if score < min_score:
                continue
            findings.append(make_finding(
                "dynamic_capture", {"kind": "url", "url": record["url"], "page": kind, "page_url": page.get("url")},
                heuristics=reasons, decoded=record["url"], title="{} request from the {} page{}".format(
                    record["type"] or "A", kind, " (inserted after load)" if record["after_load"] else ""),
                evidence=[n["evidence"] for n in chain + [node] if n.get("evidence")], chain=chain + [node],
                priority=kind, hosts=[host], initiator=record["initiator"]))
        linked = {id(script) for _s, _f, script in links}
        for script in recorder.scripts.values():
            if not script.get("text") or id(script) in linked:
                continue
            result = _code_reasons(script["text"], kind, site_host, None, allow)
            reasons = list(result["reasons"])
            if result["score"] < min_score:
                continue
            chain = chains.chain({"type": "script", "stack": script.get("stack") or {}})
            line, column = (script["start_line"], script["start_column"])
            findings.append(make_finding(
                "dynamic_capture", {"kind": "url", "url": script["url"] or page.get("url"), "line": line,
                                    "column": column, "page": kind, "runtime_kind": script["kind"]},
                heuristics=reasons, decoded=script["text"], title="Code built at runtime on the {} page ({})".format(
                    kind, script["kind"]), evidence=[script["source"]] if script.get("source") else [],
                chain=chain + [{"kind": "runtime_code", "runtime_kind": script["kind"], "url": script["url"] or "(eval)",
                                "sha256": (script.get("source") or {}).get("sha256"), "evidence": script.get("source")}],
                decoded_urls=result["decoded_urls"], priority=kind))
    return findings


async def _open(ctx: Any, url: str, label: str, evidence: EvidenceStore, settle_s: float, dwell_s: float) -> Dict[str, Any]:
    page = await ctx.new_page()
    cdp = await ctx.new_cdp_session(page)
    recorder = CdpRecorder(evidence, label)
    await recorder.attach(cdp)
    out: Dict[str, Any] = {"recorder": recorder, "url": url, "error": None}
    try:
        response = None
        try:
            response = await page.goto(url, wait_until="load", timeout=NAV_TIMEOUT_MS)
        except PlaywrightError as exc:
            out["error"] = clip(str(exc), 300)
        try:
            await page.wait_for_load_state("networkidle", timeout=settle_s * 1000)
        except PlaywrightError:
            pass
        await asyncio.sleep(dwell_s)  # a socket can take its time to deliver the code
        await recorder.drain()
        await recorder.read_load_duration()
        recorder.finalize()
        document = next((r for r in recorder.requests.values() if r["type"] == "Document"), None)
        if document is not None and document.get("text") is None and response is not None:
            try:  # the explicit read failed (evicted, or served from elsewhere): Playwright's copy
                recorder.set_body(document["id"], await response.body())
                document["body_source"] = "playwright"
            except PlaywrightError as exc:
                document["body_error"] = clip(str(exc), 200)
        if response is not None:
            out["final_url"] = page.url
            out["status"] = response.status
    finally:
        recorder.closed = True
        try:
            await cdp.detach()
        except PlaywrightError:
            pass
        await page.close()
        for task in recorder._tasks:
            if not task.done():
                task.cancel()
    return out


async def capture(root: str, evidence: Optional[EvidenceStore] = None, host_allowed_check: Optional[HostCheck] = None,
                  allow: Sequence[str] = (), rate_limit_s: float = DEFAULT_RATE_LIMIT_S, settle_s: float = SETTLE_S,
                  dwell_s: float = DWELL_S, timeout_s: float = 240.0, with_cart: bool = True) -> Dict[str, Any]:
    """Tool 4: ``{"findings", "pages", "cart_flow", "notes"}``."""
    evidence = evidence or EvidenceStore()
    engine = MandacaruEngine(host_allowed=host_allowed_check)
    site_host = host_of(root)
    notes: List[str] = []
    pages: Dict[str, Dict[str, Any]] = {}
    flow: Dict[str, Any] = {}
    blocked_orders: List[str] = []

    async def run() -> None:
        async with engine.browser_session() as (browser, proxy):
            ua = ua_for("desktop-chrome", browser.version)
            ctx = await browser.new_context(user_agent=ua, service_workers="block", viewport={"width": 1366, "height": 900},
                                            locale="en-US")

            async def refuse(route: Any) -> None:
                blocked_orders.append(route.request.url[:300])
                await route.abort()

            await ctx.route(ORDER_ROUTE_RE, refuse)  # never an order, whatever the page tries
            try:
                targets: List[Tuple[str, str]] = []
                if with_cart:
                    fetcher = SiteFetcher(root, engine.host_allowed, rate_limit_s)
                    record = await fill_cart(ctx, fetcher, ua)
                    flow.update({k: v for k, v in record.items() if k != "cart"})
                    flow["requests"] = fetcher.log
                    if record.get("cart_url"):
                        targets.append(("cart", record["cart_url"]))
                    if record.get("checkout_url"):
                        targets.append(("checkout", record["checkout_url"]))
                    if not record.get("ok"):
                        notes.append("cart flow stopped: " + "; ".join(s["why"] or s["step"] for s in record["steps"]
                                                                       if not s["ok"]))
                else:
                    targets = [("page", root)]
                for kind, url in targets:
                    pages[kind] = await _open(ctx, url, kind, evidence, settle_s, dwell_s)
            finally:
                await ctx.close()
            if proxy.blocked_hosts:
                notes.append("egress policy refused: " + ", ".join(proxy.blocked_hosts[:20]))

    await asyncio.wait_for(run(), timeout_s)
    if blocked_orders:
        notes.append("order requests the page tried, aborted: " + ", ".join(blocked_orders[:5]))
    findings = build_report(pages, site_host, allow)
    exported = {kind: dict({k: v for k, v in page.items() if k != "recorder"}, record=page["recorder"].export())
                for kind, page in pages.items()}
    return {"findings": findings, "pages": exported, "cart_flow": flow, "notes": notes,
            "document_positions": _positions(pages)}


def _positions(pages: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """For each page, the document line:column of each request made by the document's own code."""
    out: Dict[str, List[Dict[str, Any]]] = {}
    for kind, page in pages.items():
        recorder: CdpRecorder = page["recorder"]
        document = next((r for r in recorder.requests.values() if r["type"] == "Document"), None)
        if document is None:
            continue
        rows = []
        for record in recorder.requests.values():
            frame = top_frame(record["initiator"]) or {}
            if frame.get("url") == document["url"] and record is not document:
                rows.append({"url": record["url"], "type": record["type"], "line": frame.get("line"),
                             "column": frame.get("column")})
        out[kind] = rows[:200]
    return out


__all__ = ["capture", "build_report", "CdpRecorder", "Chains", "link_frames", "line_col"]
