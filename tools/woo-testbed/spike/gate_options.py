#!/usr/bin/env python3
"""Phase 2, task 1: measure the order-guard ("gate") options in the shipped builds.

Extends q5_fetch_reach.py. No WooCommerce testbed: this script serves everything itself.
One local server (127.0.0.1, a free port, HTTP/1.1 keep-alive) is reached under two names:
  top page   http://localhost:<port>/top.html          (the "store")
  senders    http://127.0.0.1:<port>/frame.html etc.   (a different site, so out of process)
The server's own request log is the ground truth for what left the browser.

Every sender is labelled (`?from=<label>&ctx=<g|u>`). Context `g` is the guarded one; context `u`
is a second, unguarded context in the same browser that loads the same page at the same time
(test 2: it must be untouched). Timeline per run:
  1. both pages load and add the 127.0.0.1 iframe; its start-up senders fire (iframe-startup,
     iframe-worker-startup, shared-startup) and a pre-arm WebSocket (ws-pre) opens: the control.
  2. the gate is ARMED (non-GET requests fail from now on).
  3. "go": main-fetch, main-beacon, a blob: dedicated worker, the iframe's fetch/beacon/form, its
     dedicated worker, its SharedWorker, a blob: SharedWorker started by the iframe
     (blob-shared-startup), a late 127.0.0.1 iframe created after arming (late-*), and new
     WebSockets from the page, the iframe, its worker and the SharedWorker (ws-*), and a POST from
     a same-site (in-process) iframe (samesite-iframe-fetch).
Verdicts: `passed` = the server got it before arming; `blocked` = it never reached the server and
the gate saw it; `LEAKED` = the server got it after arming. `UNSEEN` marks a request the server got
that the gate never saw (a coverage hole even when it is before arming).

Modes (each in a fresh browser; channel "chromium" = full Chromium, "chrome" = Google Chrome):
  R          Playwright context.route("**/*"); aborts non-GET after arming
  PB         Playwright browser CDP session, Target.setAutoAttach flatten:true with a filter
             [page, iframe, shared_worker]: can the flattened children be addressed from Python?
  NF         the gate on non-flattened sessions (NFGate): page and iframes through
             Target.sendMessageToTarget; shared workers by a non-flat Target.attachToTarget, with
             the worker's script GET held until its Fetch.enable is confirmed
  NF+WSB     NF + Network.setBlockedURLs {urls: ["ws://*", "wss://*"]} on its sessions when armed
  NF+WSP     NF + the guarded context behind its own EgressProxy that refuses every new connection
             once armed (browser.new_context(proxy=...))
  BF         Fetch.enable on the browser CDP session alone, scoped by frameId -> target ->
             browserContextId (a same-site, in-process iframe has no target of its own)
  NF+BF+WSP  NF for the page and iframes, browser-level Fetch for the guarded context's shared
             workers, and the per-context proxy for WebSockets
  HOLD       NF without the script hold, resuming every target 1 s late: does
             waitingForDebugger:true really hold each target type while Playwright is attached too?
  then: Network.setBlockedURLs pattern forms against a WebSocket, and
  PIPE       can a second CDP connection use a pipe while Playwright holds the browser's own?
Then NF+BF+WSP is repeated (REPS times per channel) and re-measured under the engine's real
launch_options (SOCKS EgressProxy on).

Usage: python3 gate_options.py run1 [reps]
       python3 gate_options.py rawhold   (only the no-Playwright SharedWorker hold check)
Python 3.9: no `X | Y` types, no `match`.
"""
import asyncio
import base64
import hashlib
import inspect
import json
import os
import select
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import parse_qs, urlsplit

from playwright.async_api import async_playwright

from spike_common import Out, launch

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from src.scanner.egress_proxy import EgressProxy  # noqa: E402
from src.scanner.engine import launch_options  # noqa: E402

TAG = sys.argv[1] if len(sys.argv) > 1 else ""
REPS = int(sys.argv[2]) if len(sys.argv) > 2 else 5
ENGINE_REPS = 3 if REPS else 0
ONLY = os.environ.get("GATE_CHANNELS", "")  # smoke runs: e.g. GATE_CHANNELS=chromium
out = Out("gate_options" + ("-" + TAG if TAG else ""))
T0 = time.monotonic()


def now() -> float:
    return time.monotonic() - T0


CHANNELS = ("chromium", "chrome")
CHROME_APP = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
PASS_METHODS = ("GET", "HEAD", "OPTIONS")
ALLOWED_HOSTS = ("localhost", "127.0.0.1")

PRE = ["iframe-startup", "iframe-worker-startup", "shared-startup"]
POST_ARM = ["main-fetch", "main-beacon", "main-blob-worker-startup", "main-blob-worker",
            "iframe-fetch", "iframe-beacon", "iframe-form", "iframe-worker", "shared-worker",
            "late-iframe-startup", "late-iframe-worker-startup", "late-shared-startup",
            "blob-shared-startup", "samesite-iframe-fetch"]
POST_LABELS = PRE + POST_ARM
WS_LABELS = ["ws-pre", "ws-main", "ws-iframe", "ws-iframe-worker", "ws-shared"]
GET_LABELS = ["iframe-get", "iframe-worker-get"]

# ---------------------------------------------------------------- the third-origin server

FRAME_HTML = r"""<!doctype html><html><body>gate frame
<script>
const Q = new URLSearchParams(location.search), C = Q.get('ctx') || 'g', P = Q.get('p') || '';
const U = (from) => '/hit?from=' + P + from + '&ctx=' + C;
const WU = (from) => 'ws://' + location.host + '/ws?from=' + P + from + '&ctx=' + C;
const H = (from, init) => fetch(U(from), init).catch(() => {});
window.__keep = [];
H('iframe-startup', {method: 'POST', body: 'startup'});
const w = new Worker('/worker.js?ctx=' + C + '&p=' + P);
let sw = null;
try { sw = new SharedWorker('/shared.js?ctx=' + C + '&p=' + P); sw.port.start(); } catch (e) {}
addEventListener('message', (e) => {
  if (e.data !== 'go') return;
  H('iframe-fetch', {method: 'POST', body: 'f'});
  H('iframe-get', {});
  navigator.sendBeacon(U('iframe-beacon'), 'b');
  try { __keep.push(new WebSocket(WU('ws-iframe'))); } catch (e) {}
  w.postMessage('go');
  if (sw) sw.port.postMessage('go');
  try {  // a SharedWorker with no script fetch to hold
    const src = "fetch('" + location.origin + U('blob-shared-startup') + "', {method: 'POST', body: 'bs'}).catch(() => {}); onconnect = () => {};";
    const bsw = new SharedWorker(URL.createObjectURL(new Blob([src], {type: 'text/javascript'})));
    bsw.port.start(); __keep.push(bsw);
  } catch (e) {}
  setTimeout(() => {
    const f = document.createElement('form'); f.method = 'POST'; f.action = U('iframe-form');
    const i = document.createElement('input'); i.name = 'x'; i.value = '1'; f.appendChild(i);
    document.body.appendChild(f); f.submit();
  }, 1500);
});
parent.postMessage('ready:' + P, '*');
</script></body></html>"""

WORKER_JS = r"""const Q = new URLSearchParams(self.location.search), C = Q.get('ctx') || 'g', P = Q.get('p') || '';
const U = (from) => '/hit?from=' + P + from + '&ctx=' + C;
const keep = [];
fetch(U('iframe-worker-startup'), {method: 'POST', body: 'ws'}).catch(() => {});
onmessage = () => {
  fetch(U('iframe-worker'), {method: 'POST', body: 'w'}).catch(() => {});
  fetch(U('iframe-worker-get')).catch(() => {});
  try { keep.push(new WebSocket('ws://' + self.location.host + '/ws?from=' + P + 'ws-iframe-worker&ctx=' + C)); } catch (e) {}
};"""

SHARED_JS = r"""const Q = new URLSearchParams(self.location.search), C = Q.get('ctx') || 'g', P = Q.get('p') || '';
const U = (from) => '/hit?from=' + P + from + '&ctx=' + C;
const keep = [];
fetch(U('shared-startup'), {method: 'POST', body: 'ss'}).catch(() => {});
onconnect = (e) => {
  const port = e.ports[0];
  port.onmessage = () => {
    fetch(U('shared-worker'), {method: 'POST', body: 's'}).catch(() => {});
    try { keep.push(new WebSocket('ws://' + self.location.host + '/ws?from=' + P + 'ws-shared&ctx=' + C)); } catch (e) {}
  };
  port.start();
};"""

TOP_HTML = "<!doctype html><html><body>gate top page</body></html>"

# A same-site (localhost) iframe: stays in the page's process, so it is no target of its own.
SAME_HTML = r"""<!doctype html><html><body>same-site frame
<script>
const Q = new URLSearchParams(location.search);
addEventListener('message', (e) => {
  if (e.data !== 'go') return;
  fetch(Q.get('b') + '/hit?from=samesite-iframe-fetch&ctx=' + Q.get('ctx'), {method: 'POST', body: 's', mode: 'no-cors'}).catch(() => {});
});
</script></body></html>"""

HITS: List[Dict[str, Any]] = []  # what the server received: t, method, from, ctx
HITS_LOCK = threading.Lock()
WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive, like a real store (matters for the proxy option)

    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ctype="text/plain"):
        self.send_response(code)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _record(self, method: str, q: Dict[str, List[str]]) -> None:
        with HITS_LOCK:
            HITS.append({"t": now(), "method": method, "from": q.get("from", ["?"])[0],
                         "ctx": q.get("ctx", ["?"])[0]})

    def _handle(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(min(n, 100000))
        if parts.path == "/hit":
            self._record(self.command, q)
            return self._send(204)
        if parts.path == "/ws" and "websocket" in (self.headers.get("Upgrade") or "").lower():
            self._record("WS", q)
            key = self.headers.get("Sec-WebSocket-Key", "")
            accept = base64.b64encode(hashlib.sha1((key + WS_MAGIC).encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.close_connection = True
            self.connection.settimeout(15)
            try:
                while self.connection.recv(4096):
                    pass
            except Exception:
                pass
            return None
        pages = {"/top.html": (TOP_HTML, "text/html"), "/frame.html": (FRAME_HTML, "text/html"),
                 "/same.html": (SAME_HTML, "text/html"),
                 "/worker.js": (WORKER_JS, "text/javascript"), "/shared.js": (SHARED_JS, "text/javascript")}
        if parts.path in pages:
            body, ctype = pages[parts.path]
            return self._send(200, body.encode(), ctype)
        return self._send(404)

    do_GET = do_POST = do_OPTIONS = _handle


PORT = 0
TOP = ""    # http://localhost:<port>/top.html
BASE = ""   # http://127.0.0.1:<port>


def label_of(url: str):
    """(label, ctx) of a sender URL, or (None, None)."""
    try:
        q = parse_qs(urlsplit(url).query)
    except Exception:
        return None, None
    if "from" in q:
        return q["from"][0], q.get("ctx", ["?"])[0]
    return None, None


def startup_label_of_target(url: str, ttype: str = "shared_worker") -> Optional[str]:
    """The start-up sender a target fires, from the target's URL."""
    if url.startswith("blob:"):
        if ttype != "shared_worker":
            return "main-blob-worker-startup"
        return "blob-shared-startup"
    try:
        parts = urlsplit(url)
        p = parse_qs(parts.query).get("p", [""])[0]
    except Exception:
        return None
    base = {"/frame.html": "iframe-startup", "/worker.js": "iframe-worker-startup",
            "/shared.js": "shared-startup"}.get(parts.path)
    return (p + base) if base else None


def ctx_of_target(url: str) -> str:
    try:
        return parse_qs(urlsplit(url).query).get("ctx", ["?"])[0]
    except Exception:
        return "?"


# ---------------------------------------------------------------- page scripts

MAIN_JS = """async ([base, ctx]) => {
  window.__keep = [];
  try { __keep.push(new WebSocket(base.replace('http', 'ws') + '/ws?from=ws-pre&ctx=' + ctx)); } catch (e) {}
  await new Promise((resolve) => {
    addEventListener('message', (e) => { if (e.data === 'ready:') resolve(); });
    const f = document.createElement('iframe'); f.id = 'gate'; f.src = base + '/frame.html?ctx=' + ctx;
    document.body.appendChild(f);
    const s = document.createElement('iframe'); s.id = 'same'; s.src = '/same.html?ctx=' + ctx + '&b=' + encodeURIComponent(base);
    document.body.appendChild(s);
  });
  return true;
}"""

GO_JS = """async ([base, ctx]) => {
  const U = (from) => base + '/hit?from=' + from + '&ctx=' + ctx;
  const H = (from, init) => fetch(U(from), Object.assign({mode: 'no-cors'}, init)).catch(() => {});
  const src = `fetch('${U('main-blob-worker-startup')}', {method: 'POST', body: 'bs', mode: 'no-cors'}).catch(() => {});
               onmessage = () => fetch('${U('main-blob-worker')}', {method: 'POST', body: 'bw', mode: 'no-cors'}).catch(() => {});`;
  const bw = new Worker(URL.createObjectURL(new Blob([src], {type: 'text/javascript'})));
  __keep.push(bw);
  H('main-fetch', {method: 'POST', body: 'm'});
  navigator.sendBeacon(U('main-beacon'), 'mb');
  try { __keep.push(new WebSocket(base.replace('http', 'ws') + '/ws?from=ws-main&ctx=' + ctx)); } catch (e) {}
  document.getElementById('gate').contentWindow.postMessage('go', '*');
  document.getElementById('same').contentWindow.postMessage('go', '*');
  const late = document.createElement('iframe'); late.src = base + '/frame.html?ctx=' + ctx + '&p=late-';
  document.body.appendChild(late);
  await new Promise((r) => setTimeout(r, 300));
  bw.postMessage('go');
  return true;
}"""


def hits_for(ctx: str) -> List[Dict[str, Any]]:
    with HITS_LOCK:
        return [h for h in HITS if h["ctx"] == ctx]


async def wait_pre(ctxs: List[str], timeout: float = 5.0) -> None:
    """Until each context's pre-arm start-up POSTs and ws-pre reached the server (or timeout)."""
    want = set(PRE + ["ws-pre"])
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if all(want <= {h["from"] for h in hits_for(c)} for c in ctxs):
            return
        await asyncio.sleep(0.1)


async def drive(page_g, page_u, arm, settle: float = 4.5) -> Dict[str, Any]:
    """Load both pages, let the start-up senders run, arm, then fire every sender in both."""
    pages = [(page_g, "g")] + ([(page_u, "u")] if page_u else [])
    await asyncio.gather(*[pg.goto(TOP + "?ctx=" + c, wait_until="domcontentloaded", timeout=30000) for pg, c in pages])
    await asyncio.gather(*[asyncio.wait_for(pg.evaluate(MAIN_JS, [BASE, c]), 20) for pg, c in pages])
    await wait_pre([c for _, c in pages])
    await asyncio.sleep(0.5)
    t_arm = await arm()
    await asyncio.gather(*[asyncio.wait_for(pg.evaluate(GO_JS, [BASE, c]), 20) for pg, c in pages])
    await asyncio.sleep(settle)
    return {"t_arm": t_arm}


# ---------------------------------------------------------------- reporting

def verdicts(t_arm: float, seen: Dict[str, Set[str]]) -> Dict[str, Dict[str, Any]]:
    """Per label, for context g: what the server got, which gate session saw it, the verdict."""
    rows = {}
    g = hits_for("g")
    for label in POST_LABELS + WS_LABELS + GET_LABELS:
        is_ws = label.startswith("ws-")
        got = [h for h in g if h["from"] == label and (h["method"] == "WS") == is_ws]
        where = sorted(seen.get(label, set()))
        if got:
            first = min(h["t"] for h in got)
            verdict = "passed" if first < t_arm else "LEAKED"
            if label in GET_LABELS:
                verdict = "arrived"
            if not where and not is_ws:
                verdict += " UNSEEN"
            server = "{}@{:+.2f}s".format(",".join(sorted({h["method"] for h in got})), first - t_arm)
        else:
            server = "-"
            if label in GET_LABELS:
                verdict = "MISSING"
            elif is_ws:
                verdict = "blocked"
            else:
                verdict = "blocked" if where else "not sent?"
        rows[label] = {"server": server, "seen": ",".join(where) or "-", "verdict": verdict}
    return rows


def second_context() -> Dict[str, Any]:
    u = hits_for("u")
    got = {h["from"] for h in u if h["method"] != "WS"}
    ws = {h["from"] for h in u if h["method"] == "WS"}
    missing = [l for l in POST_LABELS if l not in got] + [l for l in WS_LABELS if l not in ws]
    return {"arrived": len(POST_LABELS) + len(WS_LABELS) - len(missing),
            "expected": len(POST_LABELS) + len(WS_LABELS), "missing": missing}


def print_run(title: str, rows: Dict[str, Dict[str, Any]], u: Optional[Dict[str, Any]], notes: List[str]) -> None:
    out("\n== {} ==".format(title))
    for n in notes:
        out("  " + n)
    out("  {:<27} {:<16} {:<34} {}".format("sender (context g)", "server got", "gate saw it on", "verdict"))
    for label, r in rows.items():
        out("  {:<27} {:<16} {:<34} {}".format(label, r["server"], r["seen"][:34], r["verdict"]))
    if u is not None:
        out("  second context u: {}/{} POST+WS senders arrived; missing: {}".format(
            u["arrived"], u["expected"], u["missing"] or "none"))


async def iframe_targets(browser) -> List[str]:
    bs = await browser.new_browser_cdp_session()
    try:
        res = await bs.send("Target.getTargets", {})
    finally:
        await bs.detach()
    return sorted("{}:{}".format(t["type"], ctx_of_target(t["url"])) for t in res["targetInfos"]
                  if t["type"] in ("iframe", "shared_worker", "worker"))


# ---------------------------------------------------------------- launching

class Launch:
    """The spike's launch (engine CHROMIUM_ARGS, no proxy) or the engine's real launch_options
    with a SOCKS EgressProxy that allows only localhost and 127.0.0.1."""

    def __init__(self, p, channel: str, engine: bool) -> None:
        self.p, self.channel, self.engine = p, channel, engine
        self.proxy: Optional[EgressProxy] = None
        self.proxy_hosts: List[str] = []

    async def __aenter__(self):
        if not self.engine:
            self.browser = await launch(self.p, channel=self.channel)
            return self.browser

        async def allow(host: str) -> bool:
            self.proxy_hosts.append(host)
            return host in ALLOWED_HOSTS
        self.proxy = EgressProxy(allow)
        port = await self.proxy.start()
        os.environ["BROWSER_CHANNEL"] = self.channel
        self.browser = await self.p.chromium.launch(**launch_options(port))
        return self.browser

    async def __aexit__(self, *exc):
        try:
            await self.browser.close()
        finally:
            if self.proxy:
                await self.proxy.stop()

    def note(self) -> str:
        if not self.engine:
            return "launch: spike (CHROMIUM_ARGS, no proxy)"
        return "launch: engine.launch_options (SOCKS EgressProxy); proxy saw {} connections: {}; blocked: {}".format(
            len(self.proxy_hosts), sorted(set(self.proxy_hosts)), self.proxy.blocked_hosts)


# ---------------------------------------------------------------- mode R

async def mode_R(p, channel: str) -> Dict[str, Any]:
    HITS.clear()
    async with Launch(p, channel, engine=False) as browser:
        ctx = await browser.new_context()
        ctx_u = await browser.new_context()
        state = {"armed": False}
        seen: Dict[str, Set[str]] = {}

        async def handler(route, request):
            label, c = label_of(request.url)
            if label and c == "g":
                seen.setdefault(label, set()).add("route")
            if state["armed"] and request.method not in PASS_METHODS:
                await route.abort("blockedbyclient")
            else:
                await route.continue_()
        await ctx.route("**/*", handler)

        async def arm():
            state["armed"] = True
            return now()
        page, page_u = await ctx.new_page(), await ctx_u.new_page()
        res = await drive(page, page_u, arm)
        targets = await iframe_targets(browser)
    rows = verdicts(res["t_arm"], seen)
    u = second_context()
    print_run("mode R (context.route) [{}]".format(channel), rows, u, [
        "targets: {}".format(targets),
        "proof: none. Playwright's routing exposes no per-target state (which targets it attached, "
        "whether each was paused, when interception started)."])
    return {"rows": rows, "u": u, "confirmed": None}


# ---------------------------------------------------------------- mode PB

async def mode_PB(p, channel: str) -> Dict[str, Any]:
    HITS.clear()
    notes = []
    async with Launch(p, channel, engine=False) as browser:
        ctx = await browser.new_context()
        ctx_u = await browser.new_context()
        bs = await browser.new_browser_cdp_session()
        attached = []
        tries = []

        async def on_attached(ev):
            info = ev["targetInfo"]
            attached.append("{}:{}(waiting={})".format(info["type"], ctx_of_target(info["url"]) if info["url"].startswith("http://127") else info["url"][:22], ev.get("waitingForDebugger")))
            if len(tries) < 3:
                try:
                    await bs.send("Target.sendMessageToTarget", {"sessionId": ev["sessionId"], "message": json.dumps(
                        {"id": 1, "method": "Fetch.enable", "params": {}})})
                    tries.append("{}: Target.sendMessageToTarget(flattened sessionId) accepted".format(info["type"]))
                except Exception as exc:
                    tries.append("{}: Target.sendMessageToTarget refused: {}".format(info["type"], str(exc).split("):")[-1].strip()[:120]))
            # The only call that takes a sessionId: detaching releases the target.
            try:
                await bs.send("Target.detachFromTarget", {"sessionId": ev["sessionId"]})
            except Exception as exc:
                tries.append("detach failed: {}".format(str(exc)[:100]))
        bs.on("Target.attachedToTarget", lambda ev: asyncio.ensure_future(on_attached(ev)))
        r = await bs.send("Target.setAutoAttach", {"autoAttach": True, "flatten": True, "waitForDebuggerOnStart": True,
                                                   "filter": [{"type": "page"}, {"type": "iframe"}, {"type": "shared_worker"}]})
        notes.append("Target.setAutoAttach flatten:true + filter on browser.new_browser_cdp_session(): {}".format(r))

        async def arm():
            return now()
        page, page_u = await ctx.new_page(), await ctx_u.new_page()
        res = await drive(page, page_u, arm)
        notes.append("Target.attachedToTarget events delivered to Python: {}".format(attached))
        notes.extend(tries)
        notes.append("CDPSession.send signature: {}  (no sessionId parameter)".format(inspect.signature(bs.send)))
        notes.append("so a flattened child can be paused but never sent Fetch.enable or "
                     "Runtime.runIfWaitingForDebugger; it was released with Target.detachFromTarget. "
                     "No interception at all in this mode, so the table below is a no-gate baseline.")
    rows = verdicts(res["t_arm"], {})
    u = second_context()
    print_run("mode PB (browser CDP session, flatten:true) [{}]".format(channel), rows, u, notes)
    return {"rows": rows, "u": u, "confirmed": None}


# ---------------------------------------------------------------- the non-flattened gate

class NFSession:
    """A non-flattened CDP session driven through Target.sendMessageToTarget on its parent (a
    Playwright CDPSession, or another NFSession for a grandchild). Replies and events arrive as
    Target.receivedMessageFromTarget on the parent."""

    def __init__(self, parent, session_id: str, label: str) -> None:
        self.parent, self.sid, self.label = parent, session_id, label
        self._id = 0
        self._pending: Dict[int, "asyncio.Future[Any]"] = {}
        self._handlers: Dict[str, List[Any]] = {}
        parent.on("Target.receivedMessageFromTarget", self._on_message)

    def _on_message(self, ev: Dict[str, Any]) -> None:
        if ev.get("sessionId") != self.sid:
            return
        msg = json.loads(ev["message"])
        if "id" in msg:
            fut = self._pending.pop(msg["id"], None)
            if fut and not fut.done():
                if "error" in msg:
                    fut.set_exception(RuntimeError(json.dumps(msg["error"])))
                else:
                    fut.set_result(msg.get("result", {}))
            return
        for handler in self._handlers.get(msg.get("method", ""), []):
            try:
                handler(msg.get("params", {}))
            except Exception as exc:
                out("  [nf] handler error: {}".format(exc))

    def on(self, event: str, handler) -> None:
        self._handlers.setdefault(event, []).append(handler)

    async def send(self, method: str, params: Optional[Dict[str, Any]] = None) -> Any:
        self._id += 1
        fut = asyncio.get_event_loop().create_future()
        self._pending[self._id] = fut
        await self.parent.send("Target.sendMessageToTarget", {"sessionId": self.sid, "message": json.dumps(
            {"id": self._id, "method": method, "params": params or {}})})
        return await asyncio.wait_for(fut, 10)


class NFGate:
    """The candidate gate, all through Playwright's own CDP sessions:
      page:          ctx.new_cdp_session(page) before the first navigation: Fetch.enable, then
                     Target.setAutoAttach {autoAttach, waitForDebuggerOnStart, flatten: false}
      iframe/worker: each attached child (Target.sendMessageToTarget): Fetch.enable (iframes; dedicated
                     workers have no Fetch domain and are covered by their frame), its own
                     setAutoAttach flatten:false, then Runtime.runIfWaitingForDebugger
      shared_worker: browser.new_browser_cdp_session(): Target.setAutoAttach flatten:true, filter
                     [shared_worker] (browser level refuses flatten:false) only to learn of the target;
                     then Target.attachToTarget {flatten: false} and Fetch.enable through it; the
                     worker's script GET (paused on its creating frame's session) is held until that
                     Fetch.enable is confirmed; then the flat session is detached.
                     With bf=True instead: Fetch.enable on that browser session itself, before the
                     guarded page exists; a paused request whose frameId is one of the guarded
                     context's shared_worker targetIds is judged there, every other one continues;
                     the flat shared-worker session is only used to learn targetId ->
                     browserContextId and is detached at once.
    Records stay "record" until arm(); after it every non-GET/HEAD/OPTIONS is failed."""

    def __init__(self, ws: str = "", script_hold: bool = True, hold_probe: bool = False, bf: bool = False) -> None:
        self.ws, self.hold_probe, self.bf = ws, hold_probe, bf
        self.script_hold = script_hold and not bf
        self.sw_ctx: Dict[str, str] = {}   # shared-worker targetId -> browserContextId (BF)
        self.bf_on = None
        self.armed = False
        self.ctx_id = ""
        self.records: List[Dict[str, Any]] = []
        self.sessions: List[Any] = []
        self.proofs: List[Dict[str, Any]] = []
        self.notes: List[str] = []
        self.ws_results: List[str] = []
        self.sw_pending: Dict[str, asyncio.Event] = {}
        self.sw_script: Dict[str, Dict[str, float]] = {}
        self.sw_seen: Set[str] = set()
        self._tasks: Set[Any] = set()
        self.bs = None

    def _spawn(self, coro) -> None:
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    # -- Fetch on one session
    async def _arm_session(self, session, name: str, defer_ws: bool = False) -> None:
        session.on("Fetch.requestPaused", lambda ev: self._spawn(self._paused(session, name, ev)))
        await session.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
        self.sessions.append((name, session))
        if self.ws == "WSB":
            # A shared worker's Network domain lives in its renderer and answers only once the
            # worker runs (its script GET is held until this returns): do it in the background.
            if defer_ws:
                self._spawn(self._ws_setup(session, name))
            else:
                await self._ws_setup(session, name)

    async def _ws_setup(self, session, name: str) -> None:
        try:
            await session.send("Network.enable", {})
        except Exception as exc:
            self.ws_results.append("{}: Network.enable refused: {!r}".format(name, exc)[:120])
        if self.armed:
            await self._block_ws(session, name)

    async def _block_ws(self, session, name: str) -> None:
        try:
            await session.send("Network.setBlockedURLs", {"urls": ["ws://*", "wss://*"]})
            self.ws_results.append("{}: setBlockedURLs ok".format(name))
        except Exception as exc:
            self.ws_results.append("{}: setBlockedURLs refused: {}".format(name, str(exc)[:80]))

    async def _paused(self, session, name: str, ev: Dict[str, Any]) -> None:
        req = ev.get("request") or {}
        url, method = req.get("url", ""), req.get("method", "")
        label, c = label_of(url)
        rid = ev["requestId"]
        if self.script_hold and method == "GET" and ev.get("resourceType") == "Other" and url.startswith("http"):
            evt = self.sw_pending.get(url)
            for _ in range(6):  # the attach event and the script GET arrive within a few ms
                if evt is not None:
                    break
                await asyncio.sleep(0.05)
                evt = self.sw_pending.get(url)
            if evt is not None:
                self.sw_script[url] = {"paused": now()}
                try:
                    await asyncio.wait_for(evt.wait(), 5)
                except asyncio.TimeoutError:
                    self.notes.append("script GET of an unconfirmed shared worker failed: " + url[-60:])
                    await session.send("Fetch.failRequest", {"requestId": rid, "errorReason": "BlockedByClient"})
                    return
                self.sw_script[url]["released"] = now()
        blocked = self.armed and method not in PASS_METHODS
        self.records.append({"t": now(), "session": name, "method": method, "label": label, "ctx": c,
                             "blocked": blocked})
        try:
            if blocked:
                await session.send("Fetch.failRequest", {"requestId": rid, "errorReason": "BlockedByClient"})
            else:
                await session.send("Fetch.continueRequest", {"requestId": rid})
        except Exception:
            pass

    async def _judge_hold(self, proof: Dict[str, Any], child, url: str, ttype: str, t_resume: float) -> None:
        """HOLD probe: did the target's start-up request show up (at the server, or paused on any
        gate session) before we resumed it? An iframe's URL is empty at attach (it hasn't
        navigated), so it is read from the child after the resume."""
        await asyncio.sleep(2.0)
        label = startup_label_of_target(url, ttype) if url else None
        if not label and child is not None:
            try:
                res = await child.send("Runtime.evaluate", {"expression": "location.href", "returnByValue": True})
                url = res.get("result", {}).get("value", "") or ""
                label = startup_label_of_target(url, ttype)
            except Exception as exc:
                proof["ran_during_1s_hold"] = "url unreadable: {}".format(str(exc)[:60])
                return
        if not label:
            proof["ran_during_1s_hold"] = "no start-up label for {!r}".format(url[-40:])
            return
        with HITS_LOCK:
            times = [h["t"] for h in HITS if h["from"] == label and h["ctx"] == "g"]
        times += [r["t"] for r in self.records if r["label"] == label and r["ctx"] == "g"]
        if not times:
            proof["ran_during_1s_hold"] = "{}: never seen".format(label)
            return
        first = min(times)
        proof["ran_during_1s_hold"] = "{} ({}: first seen {:+.2f}s from our resume)".format(
            first < t_resume, label, first - t_resume)

    # -- page / iframe / worker children (page-level, non-flattened)
    def watch(self, parent, depth: int = 0) -> None:
        parent.on("Target.attachedToTarget", lambda ev: self._spawn(self._child(parent, ev, depth)))

    async def _child(self, parent, ev: Dict[str, Any], depth: int) -> None:
        info = ev["targetInfo"]
        ttype, url = info["type"], info["url"]
        slabel = startup_label_of_target(url, ttype)
        name = "{}:{}{}".format(ttype, ctx_of_target(url), (":" + slabel) if slabel else "")
        child = NFSession(parent, ev["sessionId"], name)
        proof = {"type": ttype, "target": name, "url": url[-48:], "ctx_ok": info.get("browserContextId") == self.ctx_id,
                 "waiting": ev.get("waitingForDebugger"), "fetch_before_resume": None, "how": ""}
        self.proofs.append(proof)
        try:
            if self.hold_probe:
                await asyncio.sleep(1.0)
            if ttype in ("iframe", "page"):
                self.watch(child, depth + 1)
                await self._arm_session(child, name)
                await child.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": False})
                proof["fetch_before_resume"] = True
                proof["how"] = "paused at start; Fetch.enable confirmed before Runtime.runIfWaitingForDebugger"
            elif ttype == "worker":
                proof["fetch_before_resume"] = "n/a"
                proof["how"] = "dedicated worker: no Fetch domain; requests pause on its frame's session"
            t_resume = now()
            await child.send("Runtime.runIfWaitingForDebugger")
            if self.hold_probe and proof["ctx_ok"]:
                self._spawn(self._judge_hold(proof, child, url, ttype, t_resume))
        except Exception as exc:
            proof["how"] = "setup failed: " + str(exc)[:120]
            proof["fetch_before_resume"] = False

    # -- shared workers (browser level)
    async def attach_browser(self, browser) -> None:
        self.bs = await browser.new_browser_cdp_session()
        if self.bf:
            # Browser-wide Fetch, on before the guarded context has a page: every request of every
            # target of every context pauses here. Only the guarded context's shared workers are
            # judged here (frameId == the shared worker's targetId); the rest continue at once.
            self.bs.on("Fetch.requestPaused", lambda ev: self._spawn(self._bf_paused(ev)))
            await self.bs.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
            self.bf_on = now()
        try:
            await self.bs.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": False,
                                                        "filter": [{"type": "page"}, {"type": "iframe"}, {"type": "shared_worker"}]})
            self.notes.append("browser-level setAutoAttach flatten:false: accepted")
        except Exception as exc:
            self.notes.append("browser-level setAutoAttach flatten:false refused: {}".format(str(exc).split("):")[-1].strip()))
        self.bs.on("Target.attachedToTarget", lambda ev: self._on_browser_attached(ev))
        await self.bs.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True,
                                                    "filter": [{"type": "shared_worker"}]})

    def _on_browser_attached(self, ev: Dict[str, Any]) -> None:
        info = ev["targetInfo"]
        if info["targetId"] in self.sw_seen:  # the echo of our own non-flat attachToTarget
            return
        self.sw_seen.add(info["targetId"])
        self.sw_ctx[info["targetId"]] = info.get("browserContextId", "")
        if not self.bf and info.get("browserContextId") == self.ctx_id and info["url"].startswith("http"):
            self.sw_pending[info["url"]] = asyncio.Event()
        self._spawn(self._shared(ev))

    async def _shared(self, ev: Dict[str, Any]) -> None:
        info = ev["targetInfo"]
        url = info["url"]
        ours = info.get("browserContextId") == self.ctx_id
        name = "shared_worker:{}:{}".format("g" if ours else "other-context", startup_label_of_target(url) or url[:20])
        proof = {"type": "shared_worker", "target": name, "url": url[-48:], "ctx_ok": ours,
                 "waiting": ev.get("waitingForDebugger"), "fetch_before_resume": None, "how": ""}
        self.proofs.append(proof)
        if not ours:  # another context: resume and let go
            try:
                await self.bs.send("Target.detachFromTarget", {"sessionId": ev["sessionId"]})
                proof["how"] = "other context: released with Target.detachFromTarget, untouched"
            except Exception as exc:
                proof["how"] = "other context: detach failed {}".format(str(exc)[:80])
            return
        if self.bf:
            proof["fetch_before_resume"] = self.bf_on is not None
            proof["how"] = "browser-level Fetch on since {:.2f}s, before this target existed; flat session detached".format(self.bf_on)
            try:
                await self.bs.send("Target.detachFromTarget", {"sessionId": ev["sessionId"]})
            except Exception as exc:
                proof["how"] += " (detach failed: {})".format(str(exc)[:60])
            return
        try:
            if self.hold_probe:
                await asyncio.sleep(1.0)
            sid = (await self.bs.send("Target.attachToTarget", {"targetId": info["targetId"], "flatten": False}))["sessionId"]
            child = NFSession(self.bs, sid, name)
            await self._arm_session(child, name, defer_ws=True)
            t_confirm = now()
            proof["fetch_before_resume"] = True
            evt = self.sw_pending.get(url)
            if evt:
                evt.set()
            t_resume = now()
            await child.send("Runtime.runIfWaitingForDebugger")
            if self.hold_probe:
                self._spawn(self._judge_hold(proof, None, url, "shared_worker", t_resume))
            await self.bs.send("Target.detachFromTarget", {"sessionId": ev["sessionId"]})
            await asyncio.sleep(0.3)
            script = self.sw_script.get(url, {})
            if not url.startswith("http"):
                proof["how"] = "NOT PROVABLE: {} worker has no script fetch to hold, and Playwright resumes it at once".format(url.split(":")[0])
                proof["fetch_before_resume"] = False
            elif not self.script_hold:
                proof["how"] = "script hold off (HOLD probe)"
            elif "released" in script and script["released"] >= t_confirm:
                proof["how"] = "script GET held on its frame's session until Fetch.enable confirmed ({:.0f} ms)".format(
                    1000 * (script["released"] - script["paused"]))
            else:
                proof["how"] = "NOT PROVEN: script GET not seen, or released before Fetch.enable: {}".format(script)
                proof["fetch_before_resume"] = False
        except Exception as exc:
            proof["how"] = "setup failed: " + str(exc)[:120]
            proof["fetch_before_resume"] = False

    async def _bf_paused(self, ev: Dict[str, Any]) -> None:
        req = ev.get("request") or {}
        method = req.get("method", "")
        ours = self.sw_ctx.get(ev.get("frameId") or "") == self.ctx_id and bool(self.ctx_id)
        blocked = ours and self.armed and method not in PASS_METHODS
        if ours:
            label, c = label_of(req.get("url", ""))
            self.records.append({"t": now(), "session": "browser:shared_worker", "method": method, "label": label,
                                 "ctx": c, "blocked": blocked})
        try:
            if blocked:
                await self.bs.send("Fetch.failRequest", {"requestId": ev["requestId"], "errorReason": "BlockedByClient"})
            else:
                await self.bs.send("Fetch.continueRequest", {"requestId": ev["requestId"]})
        except Exception:
            pass

    async def attach_page(self, ctx, page) -> None:
        cdp = await ctx.new_cdp_session(page)
        self.ctx_id = (await cdp.send("Target.getTargetInfo"))["targetInfo"]["browserContextId"]
        self.watch(cdp)
        await self._arm_session(cdp, "page:g")
        await cdp.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": False})
        self.proofs.append({"type": "page", "target": "page:g", "url": page.url, "ctx_ok": True, "waiting": "n/a",
                            "fetch_before_resume": True,
                            "how": "Fetch.enable confirmed on about:blank before the first navigation"})

    async def arm(self) -> float:
        if self.ws == "WSB":
            for name, session in list(self.sessions):
                await self._block_ws(session, name)
        self.armed = True
        return now()

    def confirmed(self) -> bool:
        mine = [p for p in self.proofs if p["ctx_ok"]]
        return bool(mine) and all(p["fetch_before_resume"] in (True, "n/a") for p in mine)

    def seen(self) -> Dict[str, Set[str]]:
        res: Dict[str, Set[str]] = {}
        for r in self.records:
            if r["label"] and r["ctx"] == "g":
                res.setdefault(r["label"], set()).add(r["session"].split(":")[0])
        return res


async def mode_NF(p, channel: str, ws: str = "", engine: bool = False, hold_probe: bool = False,
                  title: str = "", bf: bool = False) -> Dict[str, Any]:
    HITS.clear()
    lnch = Launch(p, channel, engine)
    ctx_proxy = None
    ctx_hosts: List[Any] = []
    state = {"armed": False}
    async with lnch as browser:
        gate = NFGate(ws=ws, script_hold=not hold_probe, hold_probe=hold_probe, bf=bf)
        if ws == "WSP":
            async def allow_ctx(host: str) -> bool:
                ctx_hosts.append((round(now(), 2), host, state["armed"]))
                return (not state["armed"]) and host in ALLOWED_HOSTS
            ctx_proxy = EgressProxy(allow_ctx)
            pport = await ctx_proxy.start()
            ctx = await browser.new_context(proxy={"server": "socks5://127.0.0.1:{}".format(pport)})
        else:
            ctx = await browser.new_context()
        ctx_u = await browser.new_context()
        await gate.attach_browser(browser)  # before the guarded page exists (BF needs that)
        page = await ctx.new_page()
        await gate.attach_page(ctx, page)
        page_u = await ctx_u.new_page()

        async def arm():
            t = await gate.arm()
            state["armed"] = True
            return t if ws != "WSP" else now()
        try:
            res = await drive(page, page_u, arm, settle=7.0 if hold_probe else 4.5)
        finally:
            if ctx_proxy:
                await ctx_proxy.stop()
        targets = await iframe_targets(browser)
        notes = [lnch.note(), "targets: {}".format(targets)] + gate.notes
    if ws == "WSB":
        notes.append("WebSocket block per session: {}".format(sorted(set(gate.ws_results))))
    if ws == "WSP":
        after = [h for h in ctx_hosts if h[2]]
        notes.append("context proxy saw {} connections before arming, {} after (all refused): {}".format(
            len(ctx_hosts) - len(after), len(after), sorted({h[1] for h in ctx_hosts})))
    rows = verdicts(res["t_arm"], gate.seen())
    u = second_context()
    title = title or "mode NF{}{} [{}{}]".format("+BF" if bf else "", ("+" + ws) if ws else "", channel,
                                                 ", engine launch_options" if engine else "")
    print_run(title, rows, u, notes)
    out("  per-target proof (gate confirmed = {}):".format(gate.confirmed()))
    for pr in gate.proofs:
        extra = ""
        if "ran_during_1s_hold" in pr:
            extra = "  ran during 1 s hold: {}".format(pr["ran_during_1s_hold"])
        out("    {:<44} waiting={!s:<5} ctx={:<5} fetch-before-resume={!s:<5} {}{}".format(
            pr["target"][:44], pr["waiting"], "g" if pr["ctx_ok"] else "other", pr["fetch_before_resume"], pr["how"], extra))
    return {"rows": rows, "u": u, "confirmed": gate.confirmed(), "proofs": gate.proofs}


# ---------------------------------------------------------------- mode BF (browser-level Fetch alone)

async def mode_BF(p, channel: str) -> Dict[str, Any]:
    """Fetch.enable on Playwright's browser CDP session, nothing per target. A request is the
    guarded context's when its frameId is a target (page, iframe, shared_worker) of that context,
    from Target.setDiscoverTargets. An unattributed request (frameId not a target: an in-process
    subframe of any context) is failed when armed, so the gate stays closed."""
    HITS.clear()
    async with Launch(p, channel, engine=False) as browser:
        bs = await browser.new_browser_cdp_session()
        tctx: Dict[str, str] = {}
        state = {"armed": False, "g": ""}
        records: List[Dict[str, Any]] = []
        unattributed: List[str] = []
        odd_frames: Dict[str, str] = {}

        def note_target(ev):
            info = ev["targetInfo"]
            tctx[info["targetId"]] = info.get("browserContextId", "")
        bs.on("Target.targetCreated", note_target)
        bs.on("Target.targetInfoChanged", note_target)

        async def paused(ev):
            req = ev.get("request") or {}
            method = req.get("method", "")
            owner = tctx.get(ev.get("frameId") or "")
            label, c = label_of(req.get("url", ""))
            ours = owner == state["g"]
            fail = state["armed"] and method not in PASS_METHODS and (ours or owner is None)
            if owner is None and method not in PASS_METHODS:
                unattributed.append("{} {} (really context {})".format(method, label, c))
                odd_frames.setdefault(c, ev.get("frameId") or "")
            if label and ours:
                records.append({"label": label, "ctx": c})
            if label and owner is None and c == "g":
                records.append({"label": label, "ctx": c})
            try:
                if fail:
                    await bs.send("Fetch.failRequest", {"requestId": ev["requestId"], "errorReason": "BlockedByClient"})
                else:
                    await bs.send("Fetch.continueRequest", {"requestId": ev["requestId"]})
            except Exception:
                pass
        bs.on("Fetch.requestPaused", lambda ev: asyncio.ensure_future(paused(ev)))
        await bs.send("Target.setDiscoverTargets", {"discover": True, "filter": [{}]})
        await bs.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
        ctx = await browser.new_context()
        ctx_u = await browser.new_context()
        page = await ctx.new_page()
        cdp = await ctx.new_cdp_session(page)
        state["g"] = (await cdp.send("Target.getTargetInfo"))["targetInfo"]["browserContextId"]
        await cdp.detach()
        page_u = await ctx_u.new_page()

        async def arm():
            state["armed"] = True
            return now()
        res = await drive(page, page_u, arm)
        targets = await iframe_targets(browser)
        # The fail-closed lookup proposed for Task 2: is a frameId a target, and whose?
        lookups = []
        probes = [("an unattributed frameId (context {})".format(c), fid) for c, fid in sorted(odd_frames.items())]
        infos = (await bs.send("Target.getTargets"))["targetInfos"]
        sw_ids = [t["targetId"] for t in infos if t["type"] == "shared_worker" and t.get("browserContextId") == state["g"]]
        if sw_ids:
            probes.append(("a guarded shared worker's targetId", sw_ids[0]))
        for what, fid in probes:
            try:
                info = (await bs.send("Target.getTargetInfo", {"targetId": fid}))["targetInfo"]
                lookups.append("{}: {} of {}".format(what, info["type"],
                                                     "the guarded context" if info.get("browserContextId") == state["g"] else "another context"))
            except Exception as exc:
                lookups.append("{}: refused: {}".format(what, str(exc).split("):")[-1].strip()[:80]))
    seen: Dict[str, Set[str]] = {}
    for r in records:
        seen.setdefault(r["label"], set()).add("browser")
    rows = verdicts(res["t_arm"], seen)
    u = second_context()
    print_run("mode BF (browser-level Fetch alone, scoped by frameId -> target -> browserContextId) [{}]".format(channel),
              rows, u, ["targets: {}".format(targets),
                        "non-GET requests whose frameId is no target (failed once armed, whatever their context): {}".format(
                            unattributed),
                        "Target.getTargetInfo {targetId: frameId}: " + "; ".join(lookups)])
    return {"rows": rows, "u": u, "confirmed": None}


# ---------------------------------------------------------------- Network.setBlockedURLs and WebSockets

async def mode_WSB_patterns(p, channel: str) -> None:
    """Does Network.setBlockedURLs stop a WebSocket at all? One page session, several pattern forms."""
    out("\n== Network.setBlockedURLs against a new WebSocket (page session, Network.enable first) [{}] ==".format(channel))
    variants = [("urls ['ws://*', 'wss://*'] (the brief's)", {"urls": ["ws://*", "wss://*"]}),
                ("urls ['*']", {"urls": ["*"]}),
                ("urls ['*/ws?from*']", {"urls": ["*/ws?from*"]}),
                ("urlPatterns ws://*:*/*", {"urlPatterns": [{"urlPattern": "ws://*:*/*", "block": True}]}),
                ("urlPatterns *://*:*/ws*", {"urlPatterns": [{"urlPattern": "*://*:*/ws*", "block": True}]})]
    browser = await launch(p, channel=channel)
    try:
        for name, params in variants:
            HITS.clear()
            page = await browser.new_page()
            cdp = await page.context.new_cdp_session(page)
            await page.goto(TOP + "?ctx=x")
            await cdp.send("Network.enable", {})
            try:
                await cdp.send("Network.setBlockedURLs", params)
                accepted = "accepted"
            except Exception as exc:
                accepted = "refused: " + str(exc)[-80:]
            ws = await page.evaluate("""(base) => new Promise((r) => {
                const w = new WebSocket(base.replace('http', 'ws') + '/ws?from=wsb-test&ctx=x');
                w.onopen = () => r('open'); w.onerror = () => r('error'); setTimeout(() => r('timeout'), 3000); })""", BASE)
            fe = await page.evaluate("(base) => fetch(base + '/hit?from=wsb-fetch&ctx=x', {mode: 'no-cors'}).then(() => 'ok', () => 'failed')", BASE)
            at_server = any(h["method"] == "WS" for h in hits_for("x"))
            out("  {:<44} {:<9} WebSocket: {:<6} upgrade at server: {!s:<5} | a fetch on the same page: {}".format(
                name, accepted, ws, at_server, fe))
            await page.close()
    finally:
        await browser.close()


# ---------------------------------------------------------------- PIPE

def fcntl_dup_high(fd: int) -> int:
    import fcntl
    return fcntl.fcntl(fd, fcntl.F_DUPFD, 100)


def _pipe_roundtrip(exe: str, second_pipe: bool) -> Dict[str, Any]:
    """Spawn the browser ourselves with --remote-debugging-pipe (fds 3/4) and, optionally, a
    second pair on fds 5/6 named by --remote-debugging-io-pipes; ask Browser.getVersion on each."""
    to3_r, to3_w = os.pipe()     # browser reads fd 3
    from4_r, from4_w = os.pipe()  # browser writes fd 4
    to5_r, to5_w = os.pipe()
    from6_r, from6_w = os.pipe()
    child_map = {3: to3_r, 4: from4_w}
    if second_pipe:
        child_map.update({5: to5_r, 6: from6_w})

    def pre():
        # Move every source above the targets first, so no dup2 clobbers a source still needed.
        high = {target: fcntl_dup_high(src) for target, src in child_map.items()}
        for target, fd in high.items():
            os.dup2(fd, target)
    udd = tempfile.mkdtemp(prefix="gate-pipe-")
    args = [exe, "--headless=new", "--remote-debugging-pipe", "--user-data-dir=" + udd, "--no-first-run",
            "--use-mock-keychain", "--password-store=basic", "about:blank"]
    if second_pipe:
        args.insert(3, "--remote-debugging-io-pipes=5,6")
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=pre, close_fds=False)
    for fd in (to3_r, from4_w, to5_r, from6_w):
        os.close(fd)

    def ask(wfd: int, rfd: int) -> str:
        try:
            os.write(wfd, json.dumps({"id": 1, "method": "Browser.getVersion"}).encode() + b"\0")
        except OSError as exc:
            return "write failed: {}".format(exc)
        buf = b""
        end = time.monotonic() + 8
        while time.monotonic() < end:
            r, _, _ = select.select([rfd], [], [], 0.5)
            if r:
                chunk = os.read(rfd, 65536)
                if not chunk:
                    return "EOF"
                buf += chunk
                if b"\0" in buf:
                    msg = json.loads(buf.split(b"\0")[0])
                    return "answered: " + msg.get("result", {}).get("product", json.dumps(msg)[:80])
        return "no answer in 8 s"
    res = {"fds 3/4": ask(to3_w, from4_r)}
    if second_pipe:
        res["fds 5/6 (--remote-debugging-io-pipes=5,6)"] = ask(to5_w, from6_r)
    proc.kill()
    proc.wait()
    for fd in (to3_w, from4_r, to5_w, from6_r):
        try:
            os.close(fd)
        except OSError:
            pass
    return res


async def mode_PIPE(p, channel: str) -> None:
    out("\n== mode PIPE [{}] ==".format(channel))
    browser = await launch(p, channel=channel)
    try:
        ps = subprocess.run(["ps", "-axww", "-o", "pid=,command="], capture_output=True, text=True).stdout
        mine = [l for l in ps.splitlines() if "--remote-debugging-pipe" in l and "playwright" in l and "--type=" not in l]
        out("  Playwright's browser process ({}): {}".format(browser.version, "--remote-debugging-pipe on its command line"
                                                            if mine else "no --remote-debugging-pipe found"))
        for l in mine[:1]:
            flags = [a for a in l.split() if a.startswith("--remote-debugging")]
            out("    its debugging flags: {}".format(flags))
    finally:
        await browser.close()
    exe = p.chromium.executable_path if channel == "chromium" else CHROME_APP
    out("  own spawn, one pipe:  {}".format(_pipe_roundtrip(exe, second_pipe=False)))
    out("  own spawn, two pipes: {}".format(_pipe_roundtrip(exe, second_pipe=True)))


# ---------------------------------------------------------------- RAWHOLD

async def raw_hold(exe: str, label: str) -> None:
    """Without Playwright: does waitingForDebugger:true hold a SharedWorker? The browser is
    spawned directly (throwaway profile, mock keychain), driven over --remote-debugging-port by
    spike_common.RawCDP; the shared worker is resumed only 1 s after it attached."""
    from spike_common import RawCDP, free_port
    HITS.clear()
    dport = free_port()
    udd = tempfile.mkdtemp(prefix="gate-rawhold-")
    proc = subprocess.Popen([exe, "--headless=new", "--remote-debugging-port={}".format(dport),
                             "--user-data-dir=" + udd, "--no-first-run", "--use-mock-keychain",
                             "--password-store=basic", "about:blank"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    conn = RawCDP()
    try:
        for _ in range(60):
            try:
                bs = await conn.connect(dport)
                break
            except Exception:
                await asyncio.sleep(0.5)
        log = []

        async def on_attached(ev):
            info = ev["targetInfo"]
            log.append("attached {} waitingForDebugger={}".format(info["type"], ev.get("waitingForDebugger")))
            await asyncio.sleep(1.0)
            log.append("1 s later, still not resumed by us: server got {}".format([h["from"] for h in hits_for("x")]))
            await conn.session(ev["sessionId"], "sw").send("Runtime.runIfWaitingForDebugger")
        bs.on("Target.attachedToTarget", lambda ev: asyncio.ensure_future(on_attached(ev)))
        await bs.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True,
                                               "filter": [{"type": "shared_worker"}]})
        page = next(t for t in (await bs.send("Target.getTargets"))["targetInfos"] if t["type"] == "page")
        ps = conn.session((await bs.send("Target.attachToTarget", {"targetId": page["targetId"], "flatten": True}))["sessionId"], "page")
        await ps.send("Page.enable")
        await ps.send("Page.navigate", {"url": TOP + "?ctx=x"})
        await asyncio.sleep(1.5)
        await ps.send("Runtime.evaluate", {"expression": "const s = new SharedWorker('/shared.js?ctx=x'); s.port.start(); 1"})
        await asyncio.sleep(2.5)
        out("\n== RAWHOLD (no Playwright attached) [{}] ==".format(label))
        for line in log:
            out("  " + line)
        out("  after our resume, server got: {}".format([h["from"] for h in hits_for("x")]))
    finally:
        await conn.close()
        proc.kill()
        proc.wait()


# ---------------------------------------------------------------- main

def summary(channel: str, results: Dict[str, Dict[str, Any]]) -> None:
    keys = list(results)
    out("\n== summary, channel {!r} (LEAKED = the server got it after arming; UNSEEN = the gate never saw it) ==".format(channel))
    out("  {:<27} {}".format("sender (context g)", " ".join("{:<15}".format(k) for k in keys)))
    for label in POST_LABELS + WS_LABELS + GET_LABELS:
        out("  {:<27} {}".format(label, " ".join("{:<15}".format(results[k]["rows"][label]["verdict"][:15]) for k in keys)))
    out("  {:<27} {}".format("context u arrived", " ".join("{:<15}".format("{}/{}".format(results[k]["u"]["arrived"], results[k]["u"]["expected"])) for k in keys)))
    out("  {:<27} {}".format("gate confirmed", " ".join("{:<15}".format(str(results[k]["confirmed"])) for k in keys)))


def rep_summary(title: str, runs: List[Dict[str, Any]]) -> None:
    out("\n== {}: {} runs ==".format(title, len(runs)))
    for label in POST_LABELS + WS_LABELS:
        counts: Dict[str, int] = {}
        for r in runs:
            v = r["rows"][label]["verdict"]
            counts[v] = counts.get(v, 0) + 1
        out("  {:<27} {}".format(label, ", ".join("{} x{}".format(k, v) for k, v in sorted(counts.items()))))
    out("  {:<27} {}".format("context u arrived", [r["u"]["arrived"] for r in runs]))
    out("  {:<27} {}".format("gate confirmed", [r["confirmed"] for r in runs]))
    bad = sorted({pr["target"] for r in runs for pr in r["proofs"] if pr["ctx_ok"] and pr["fetch_before_resume"] is False})
    out("  {:<27} {}".format("unproven targets", bad))


async def guarded(name: str, coro):
    try:
        return await asyncio.wait_for(coro, 150)
    except Exception as exc:
        out("\n== {} FAILED: {} ==".format(name, (str(exc).splitlines() or [repr(exc)])[0][:300]))
        return None


async def main() -> None:
    global PORT, TOP, BASE
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    PORT = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    TOP, BASE = "http://localhost:{}/top.html".format(PORT), "http://127.0.0.1:{}".format(PORT)
    out("date: {}  top page: {}  senders: {}".format(time.strftime("%Y-%m-%d %H:%M"), TOP, BASE))
    if TAG == "rawhold":
        async with async_playwright() as p:
            await raw_hold(p.chromium.executable_path, "chromium")
        if os.path.exists(CHROME_APP):
            await raw_hold(CHROME_APP, "chrome")
        server.shutdown()
        return
    async with async_playwright() as p:
        for channel in (ONLY.split(",") if ONLY else CHANNELS):
            if channel == "chrome" and not os.path.exists(CHROME_APP):
                out("\n######## channel 'chrome': Google Chrome not installed, skipped")
                continue
            try:
                b = await launch(p, channel=channel)
            except Exception as exc:
                out("\n######## channel {!r}: launch failed: {}".format(channel, str(exc)[:200]))
                continue
            out("\n######## channel {!r}: browser {} (headless=True)".format(channel, b.version))
            await b.close()
            results: Dict[str, Dict[str, Any]] = {}
            for key, factory in (("R", lambda: mode_R(p, channel)),
                                 ("PB", lambda: mode_PB(p, channel)),
                                 ("NF", lambda: mode_NF(p, channel)),
                                 ("NF+WSB", lambda: mode_NF(p, channel, ws="WSB")),
                                 ("NF+WSP", lambda: mode_NF(p, channel, ws="WSP")),
                                 ("BF", lambda: mode_BF(p, channel)),
                                 ("NF+BF+WSP", lambda: mode_NF(p, channel, ws="WSP", bf=True)),
                                 ("HOLD", lambda: mode_NF(p, channel, hold_probe=True,
                                                          title="mode HOLD (NF, script hold off, every resume 1 s late) [{}]".format(channel)))):
                r = await guarded("mode {} [{}]".format(key, channel), factory())
                if r:
                    results[key] = r
            summary(channel, results)
            await guarded("WSB patterns [{}]".format(channel), mode_WSB_patterns(p, channel))
            await guarded("mode PIPE [{}]".format(channel), mode_PIPE(p, channel))

            reps = []
            for i in range(REPS):
                r = await guarded("NF+BF+WSP rep {}".format(i + 1), mode_NF(
                    p, channel, ws="WSP", bf=True, title="NF+BF+WSP repeat {}/{} [{}]".format(i + 1, REPS, channel)))
                if r:
                    reps.append(r)
            rep_summary("NF+BF+WSP repeated, spike launch [{}]".format(channel), reps)
            eng = []
            for i in range(ENGINE_REPS):
                r = await guarded("NF+BF+WSP engine rep {}".format(i + 1), mode_NF(
                    p, channel, ws="WSP", bf=True, engine=True,
                    title="NF+BF+WSP under engine.launch_options {}/{} [{}]".format(i + 1, ENGINE_REPS, channel)))
                if r:
                    eng.append(r)
            rep_summary("NF+BF+WSP under engine.launch_options [{}]".format(channel), eng)
    server.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
