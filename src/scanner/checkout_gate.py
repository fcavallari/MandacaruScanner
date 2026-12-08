"""CheckoutGate: the order guard of the checkout test run.

It records every request the checkout page, its iframes and its workers make, and once armed
fails every request whose method isn't GET, HEAD or OPTIONS, so Place Order can be clicked
without an order reaching the store. The mechanism is the one Task 1 measured and chose
(docs/checkout-gate-measurement.md, "Decision", NF+BF+WSP), through Playwright's own CDP sessions:

* The page session (`start`, on about:blank) and every page or iframe target under it, attached
  non-flattened (Python can't address flattened child sessions) and driven through
  `Target.sendMessageToTarget`: Fetch at the request stage, confirmed before each target is
  resumed. Each such request is recorded and judged on its own session. Dedicated workers have no
  Fetch domain: their requests pause on their owning frame's session.
* The browser session (`prepare`, before the context has a page): browser-wide Fetch, which is
  where shared workers' requests are judged, plus flat auto-attach to learn each shared worker's
  context. Every other request pauses there too. One of a known guarded frame is continued (its own
  session judges it); one of another context is continued untouched. Anything it can't attribute
  after a re-check (`Target.getTargetInfo`, then `Page.getFrameTree`) is recorded, judged like a
  shared worker's request and clears `confirmed` for good.
* WebSockets: Fetch never sees one, so `arm()` calls the browser's EgressProxy.refuse_all().
  A socket opened before arming stays open; its frames are recorded (method "WEBSOCKET").

The host policy is EgressGuard's (`netguard.url_is_allowed`), and `blocked_hosts` means the same.
The checkout runs in its own browser: another context's in-process frames (every iframe while
its document loads) are not targets and can't be attributed, so their requests are recorded,
failed once armed (non-safe methods) and leave the gate unconfirmed. A target whose context id
is missing counts as the guarded context's. One gate per browser: with two at once in Chromium 148,
while the first still held a shared worker's session, the second's browser-wide Fetch.enable failed
("target closed") and its context could open no page. Call close() at the end of the run.
"""
import asyncio
import base64
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import unquote_plus, urlparse, urlsplit

from playwright.async_api import CDPSession
from playwright.async_api import Error as PlaywrightError

from .card_match import find_card
from .egress_proxy import EgressProxy
from .netguard import HostCheck, url_is_allowed

MAX_BODY_BYTES = 65536   # kept per request, for card_hits; the whole body is searched first
MAX_SCAN_BODY_BYTES = 16 * 1024 * 1024  # searched per request; a longer body counts as unread
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
MAX_URL_CHARS = 65536    # a recorded URL is page-supplied too
MAX_KNOWN_IDS = 5000     # frame and target ids remembered; past it a request is unattributed
MAX_SOCKETS = 500        # WebSocket URLs remembered per session
MAX_PROBLEMS = 50
CHILD_TIMEOUT_S = 10.0   # a command to a non-flattened child session
LOOKUP_TIMEOUT_S = 5.0   # the attribution re-check
FETCH_ALL = {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}
AUTO_ATTACH = {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": False}
CDP_ERRORS = (PlaywrightError, RuntimeError, asyncio.TimeoutError)  # a refused command, a target gone


@dataclass
class GateRequest:
    url: str
    method: str
    body: bytes
    phase: str          # "before" | "after" arming
    # "page" | "iframe" | "shared_worker", "worker" (a dedicated worker's WebSocket frames; its
    # requests pause on, and are recorded under, its frame) or "unknown" (unattributed)
    target: str
    resource_type: str
    method_override: Optional[str] = None
    # Some of the body wasn't searched for the card: CDP said there was a body (hasPostData) but
    # sent none or only part of its bytes (a file-backed or streamed part), the body was longer
    # than MAX_SCAN_BODY_BYTES, or it was cut to MAX_BODY_BYTES with no card to search for.
    # Blob bodies (fetch, sendBeacon) do come inline in Chromium 148.
    body_unread: bool = False


def _cut_b64(data: str, limit: int) -> bytes:
    """At most ``limit`` bytes of a base64 payload, decoding no more than that."""
    return base64.b64decode(data[:(limit // 3 + 1) * 4])[:limit]


def _body(request: dict) -> Tuple[bytes, bool]:
    """(the body, up to MAX_SCAN_BODY_BYTES, incomplete). Incomplete when an entry came without
    its bytes (a file-backed or streamed part) or the body ran past MAX_SCAN_BODY_BYTES."""
    limit = MAX_SCAN_BODY_BYTES
    entries = request.get("postDataEntries")
    if isinstance(entries, list) and entries:
        out, incomplete = b"", False
        for entry in entries:
            if len(out) > limit:
                incomplete = True
                break
            if isinstance(entry, dict) and isinstance(entry.get("bytes"), str):
                out += _cut_b64(entry["bytes"], limit + 1 - len(out))
            else:
                incomplete = True
        return out[:limit], incomplete or len(out) > limit
    data = request.get("postData")
    if not isinstance(data, str):
        return b"", False
    out = data[:limit + 1].encode("utf-8", "replace")
    return out[:limit], len(data) > limit or len(out) > limit


def _php_name(key: str) -> str:
    """The name PHP registers a query key under: cut at a NUL, leading spaces dropped, `.` and
    space made `_`, an array key cut at its `[`, an unmatched `[` made `_` (the rest kept)."""
    key = key.split("\x00", 1)[0].lstrip(" ")
    out = []
    for i, ch in enumerate(key):
        if ch == "[":
            if "]" not in key[i + 1:]:
                out.append("_" + key[i + 1:])
            break
        out.append("_" if ch in " ." else ch)
    return "".join(out)


def _read_override(url: str, headers: Any) -> Tuple[Optional[str], bool]:
    """(what to record, unsafe). Every header PHP would key as `HTTP_X_HTTP_METHOD_OVERRIDE` (name
    upper-cased, `-` and `_` alike: a server may pass underscores through) and every query key PHP
    reads as `_method` counts, in any order or number (WordPress prefers `$_GET['_method']`, PHP
    keeps the last duplicate). The query is read split on `&` and again on `&` and `;` (a non-default
    arg_separator.input); both readings count. Unsafe when any value isn't exactly a safe method.
    Recorded: the first unsafe value, else the first value, cut to 10 characters."""
    values: List[str] = []
    if isinstance(headers, dict):
        values += [str(v) for k, v in headers.items()
                   if str(k).upper().replace("-", "_") == "X_HTTP_METHOD_OVERRIDE"]
    try:
        query = urlsplit(url).query
    except ValueError:
        query = ""
    for pair in query.split("&") + query.replace(";", "&").split("&"):
        key, _sep, value = pair.partition("=")
        if _php_name(unquote_plus(key)) == "_method":
            values.append(unquote_plus(value))
    unsafe = [v for v in values if v.upper() not in SAFE_METHODS]
    shown = (unsafe or values or [None])[0]
    return (shown[:10] if shown is not None else None), bool(unsafe)


class _Child:
    """A non-flattened target session, driven through Target.sendMessageToTarget on its parent.
    Its replies and events reach it through the parent's router (CheckoutGate._route)."""

    def __init__(self, parent: Any, session_id: str):
        self.parent, self.session_id = parent, session_id
        self.target = ""   # set for a page or iframe child
        self.alive = True
        self._handlers: Dict[str, Callable[[dict], None]] = {}
        self._pending: Dict[int, "asyncio.Future[Any]"] = {}
        self._next_id = 0

    def on(self, method: str, handler: Callable[[dict], None]) -> None:
        self._handlers[method] = handler

    async def send(self, method: str, params: Optional[dict] = None) -> Any:
        self._next_id += 1
        mid = self._next_id
        fut = asyncio.get_running_loop().create_future()
        self._pending[mid] = fut
        try:
            await self.parent.send("Target.sendMessageToTarget", {
                "sessionId": self.session_id, "message": json.dumps({"id": mid, "method": method, "params": params or {}})})
            return await asyncio.wait_for(fut, CHILD_TIMEOUT_S)
        finally:
            self._pending.pop(mid, None)
            if fut.done() and not fut.cancelled():
                fut.exception()  # settled by gone() while the message was still being sent: retrieved

    def deliver(self, message: str) -> None:
        msg = json.loads(message)
        if "id" in msg:
            fut = self._pending.get(msg["id"])
            if fut is not None and not fut.done():
                if "error" in msg:
                    fut.set_exception(RuntimeError(json.dumps(msg["error"])[:300]))
                else:
                    fut.set_result(msg.get("result") or {})
            return
        handler = self._handlers.get(msg.get("method") or "")
        if handler is not None:
            handler(msg.get("params") or {})

    def gone(self) -> None:
        self.alive = False
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(RuntimeError("target detached"))


class CheckoutGate:
    def __init__(self, browser, ctx, host_allowed: HostCheck, max_requests: int = 2000,
                 proxy: Optional[EgressProxy] = None, card: Optional[str] = None):
        self.browser, self.ctx, self.host_allowed = browser, ctx, host_allowed
        self.max_requests, self.proxy = max_requests, proxy
        self.card = card  # the test number: each whole body is searched for it before it is cut
        self.requests: List[GateRequest] = []
        self.failed_after_arm: List[GateRequest] = []  # failed while armed, capped at max_requests too
        self.dropped = 0          # requests not kept in `requests` (past max_requests)
        self.bodies_unread = 0    # requests with a body not wholly searched (see GateRequest.body_unread)
        self.blocked_hosts: List[str] = []
        self.problems: List[str] = []  # why the gate isn't confirmed; any entry makes it false for good
        self._armed = self._prepared = self._started = self._closed = False
        self._bs: Optional[CDPSession] = None
        self._cdp: Optional[CDPSession] = None
        self._ctx_id: Optional[str] = None
        # A guarded page or iframe target's requests are left to its own session only once that
        # session is confirmed (arrived paused, Fetch.enable and auto-attach replied): `_covered`.
        # Any other guarded target's requests are judged on the browser session.
        self._targets: Set[str] = set()  # guarded page and iframe targets
        # those whose current session is confirmed (set just before resuming), with that session:
        # dropped when the target attaches again or that session detaches
        self._covered: Dict[str, Any] = {}
        self._frames: Dict[str, str] = {}  # in-process frame id -> the target whose session reported it
        self._shared: Set[str] = set()   # guarded shared-worker targets
        self._others: Set[str] = set()   # targets of other contexts
        self._watching: Set[str] = set()  # guarded shared workers we attach to (non-flattened)
        self._frame_sessions: List[Tuple[Any, str]] = []  # (page or iframe session, its target), for getFrameTree
        self._children: List[_Child] = []
        self._listeners: List[Tuple[Any, str, Callable]] = []  # on Playwright's sessions (close() drops bs's)
        self._verdicts: Dict[str, "asyncio.Future[bool]"] = {}
        self._tasks: Set[asyncio.Task] = set()

    # ---------- the interface

    @property
    def confirmed(self) -> bool:
        return self._prepared and self._started and not self.problems

    @property
    def armed(self) -> bool:
        return self._armed

    @property
    def cdp(self) -> Optional[CDPSession]:
        return self._cdp

    async def prepare(self) -> None:
        """Browser-wide Fetch and shared-worker discovery; before ctx.new_page()."""
        if self.ctx.pages:
            self._fail("the context already had a page at prepare()")
        bs = self._bs = await self.browser.new_browser_cdp_session()
        kids = self._route(bs)
        self._listen(bs, "Fetch.requestPaused", lambda ev: self._spawn(self._browser_paused(ev)))
        self._listen(bs, "Target.attachedToTarget", lambda ev: self._shared_attached(kids, ev))
        try:
            await bs.send("Fetch.enable", FETCH_ALL)
            await bs.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True,
                                                   "flatten": True, "filter": [{"type": "shared_worker"}]})
        except CDP_ERRORS as exc:
            self._fail(f"browser-wide setup failed: {exc}")
        self._prepared = True

    async def start(self, page) -> CDPSession:
        """The page's own session, set up on about:blank; before the first goto. Returns it."""
        if not self._prepared:
            self._fail("start() before prepare()")
        if page.url not in ("", "about:blank"):
            self._fail("start() after the first navigation")
        cdp = self._cdp = await self.ctx.new_cdp_session(page)
        try:
            info = (await cdp.send("Target.getTargetInfo"))["targetInfo"]
            self._ctx_id, target = info["browserContextId"], info["targetId"]
        except (KeyError, TypeError, *CDP_ERRORS) as exc:
            self._fail(f"page target unreadable: {exc}")
            target = ""
        if target:
            self._targets.add(target)
        self._watch_frame(cdp, "page", target)  # handlers before anything is enabled
        try:
            await self._arm_frame_session(cdp)
            if target:
                self._covered[target] = cdp
        except CDP_ERRORS as exc:
            self._fail(f"page setup failed: {exc}")
        self._started = True
        return cdp

    def arm(self) -> None:
        """From now on every non-safe request is failed, and the proxy opens no new connection."""
        self._armed = True
        if self.proxy is not None:
            self.proxy.refuse_all()

    async def close(self) -> None:
        """Browser-wide Fetch off and the browser session detached, child sessions detached: the
        rest of the browser is released. The page session is left as it is (the load still uses
        it), so the main frame stays judged, but the iframes and workers are no longer guarded:
        close an armed gate only once its page or context is closed. Idempotent."""
        if self._closed:
            return
        self._closed = True
        for child in reversed(self._children):
            await self._quietly(child.parent.send("Target.detachFromTarget", {"sessionId": child.session_id}))
        if self._bs is not None:
            await self._quietly(self._bs.send("Fetch.disable"))
            await self._quietly(self._bs.send("Target.setAutoAttach", {
                "autoAttach": False, "waitForDebuggerOnStart": False, "flatten": True}))
            for session, event, handler in self._listeners:
                if session is self._bs:
                    session.remove_listener(event, handler)
            await self._quietly(self._bs.detach())
        if self._tasks:
            await asyncio.wait(list(self._tasks), timeout=LOOKUP_TIMEOUT_S)

    # ---------- sessions and targets

    def _arrived_paused(self, event: dict) -> bool:
        return event.get("waitingForDebugger") is True

    def _fail(self, why: str) -> None:
        if len(self.problems) < MAX_PROBLEMS:  # the rest only repeat that it isn't confirmed
            print(f"[checkout-gate] not confirmed: {why[:300]}")
            self.problems.append(why[:300])

    def _spawn(self, coro) -> None:
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._task_done)

    def _task_done(self, task: asyncio.Task) -> None:
        self._tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:  # a bug: fail closed, say so
            self._fail(f"internal error: {task.exception()!r}")

    def _listen(self, session: Any, event: str, handler: Callable[[dict], None]) -> None:
        """Every CDP event handler runs through here: one that raises makes the gate unconfirmed."""
        def safe(ev: dict) -> None:
            try:
                handler(ev)
            except Exception as exc:
                self._fail(f"{event} handler failed: {exc!r}")

        session.on(event, safe)
        if not isinstance(session, _Child):
            self._listeners.append((session, event, safe))

    async def _quietly(self, coro) -> None:
        try:
            await coro
        except CDP_ERRORS as exc:
            print(f"[checkout-gate] close: {str(exc)[:200]}")

    def _route(self, parent: Any) -> Dict[str, _Child]:
        """One router per parent: its non-flattened children's messages, by sessionId."""
        kids: Dict[str, _Child] = {}

        def received(ev: dict) -> None:
            kid = kids.get(ev.get("sessionId") or "")
            if kid is not None:
                kid.deliver(ev.get("message") or "{}")

        def detached(ev: dict) -> None:  # a target gone (or let go): forget its session
            kid = kids.pop(ev.get("sessionId") or "", None)
            if kid is not None:
                kid.gone()
                if self._covered.get(kid.target) is kid:  # its requests are no longer judged there
                    del self._covered[kid.target]
                if kid in self._children:
                    self._children.remove(kid)
                self._frame_sessions = [(s, t) for s, t in self._frame_sessions if s is not kid]

        self._listen(parent, "Target.receivedMessageFromTarget", received)
        self._listen(parent, "Target.detachedFromTarget", detached)
        return kids

    def _remember(self, ids: Set[str], target_id: Any) -> None:
        if isinstance(target_id, str) and target_id and len(ids) < MAX_KNOWN_IDS:
            ids.add(target_id)

    def _note_frame(self, frame_id: Any, target: str) -> None:
        if (isinstance(frame_id, str) and frame_id and frame_id not in self._targets
                and frame_id not in self._frames and len(self._frames) < MAX_KNOWN_IDS):
            self._frames[frame_id] = target

    def _watch_frame(self, session: Any, kind: str, target: str) -> None:
        """Handlers of a page or iframe session; registered before anything is enabled on it."""
        kids = self._route(session)
        self._frame_sessions.append((session, target))
        self._listen(session, "Fetch.requestPaused", lambda ev: self._spawn(self._judge(session, kind, ev)))
        self._listen(session, "Target.attachedToTarget", lambda ev: self._attached(session, kids, ev))
        self._listen(session, "Page.frameAttached", lambda ev: self._note_frame(ev.get("frameId"), target))
        self._watch_sockets(session, kind)

    async def _arm_frame_session(self, session: Any) -> None:
        await session.send("Fetch.enable", FETCH_ALL)
        await session.send("Page.enable")      # frameAttached: in-process frames' ids
        await session.send("Network.enable")   # WebSocket frames
        await session.send("Target.setAutoAttach", AUTO_ATTACH)

    def _attached(self, parent: Any, kids: Dict[str, _Child], ev: dict) -> None:
        """A target under a guarded page or iframe. Runs synchronously, so a frame's id is known
        before any of its requests can pause."""
        info, sid = ev.get("targetInfo") or {}, ev.get("sessionId")
        if not sid:
            return
        child = kids[sid] = _Child(parent, sid)
        self._children.append(child)
        ttype = info.get("type")
        if self._ctx_id is None or info.get("browserContextId") not in (None, self._ctx_id):
            self._remember(self._others, info.get("targetId"))
            self._spawn(self._release(child))
            return
        target, paused = str(info.get("targetId") or ""), self._arrived_paused(ev)
        if ttype in ("page", "iframe"):
            if target:
                self._targets.add(target)
            child.target = target
            self._covered.pop(target, None)  # attached again: covered only once this session is confirmed
            self._frames.pop(target, None)  # a target now: covered only through its own session
            if not paused:
                self._fail(f"{ttype} target was already running when it attached: {str(info.get('url'))[:120]}")
        self._spawn(self._set_up(child, ttype, target, paused))

    async def _set_up(self, child: _Child, ttype: str, target: str, paused: bool) -> None:
        if ttype in ("page", "iframe"):
            self._watch_frame(child, ttype, target)
            try:
                await self._arm_frame_session(child)
                if paused and target and child.alive:  # just before the resume: its session judges it now
                    self._covered[target] = child
            except CDP_ERRORS as exc:
                self._fail(f"{ttype} setup failed: {exc}")
        elif ttype == "worker":  # no Fetch domain; covered by its frame. Network: its WebSocket frames
            self._watch_sockets(child, "worker")
            try:
                await child.send("Network.enable")
            except CDP_ERRORS as exc:
                print(f"[checkout-gate] worker Network.enable failed: {str(exc)[:200]}")
        try:
            await child.send("Runtime.runIfWaitingForDebugger")
        except CDP_ERRORS as exc:
            print(f"[checkout-gate] resume failed: {str(exc)[:200]}")

    async def _release(self, child: _Child) -> None:
        """Another context's target: resumed untouched, then let go."""
        await self._quietly(child.send("Runtime.runIfWaitingForDebugger"))
        await self._quietly(child.parent.send("Target.detachFromTarget", {"sessionId": child.session_id}))

    def _shared_attached(self, kids: Dict[str, _Child], ev: dict) -> None:
        """Browser-level (flat) attach of a shared worker: learn its context, then let it go."""
        info, sid = ev.get("targetInfo") or {}, ev.get("sessionId")
        tid = info.get("targetId")
        if not sid or tid in self._watching or sid in kids:
            return  # the echo of our own non-flattened attach below
        if self._ctx_id is None or info.get("browserContextId") not in (None, self._ctx_id):
            self._remember(self._others, tid)  # before start() no target can be the guarded context's
            self._spawn(self._quietly(self._bs.send("Target.detachFromTarget", {"sessionId": sid})))
            return
        self._remember(self._shared, tid)
        self._watching.add(tid)
        if not info.get("browserContextId"):
            self._fail("a shared worker's context can't be read")
        if not self._arrived_paused(ev):
            self._fail(f"shared worker was already running when it attached: {str(info.get('url'))[:120]}")
        self._spawn(self._watch_shared(kids, tid, sid))

    async def _watch_shared(self, kids: Dict[str, _Child], tid: str, flat_sid: str) -> None:
        """Its requests are judged on the browser session; a non-flattened session records its
        WebSocket frames (best effort: the worker isn't held while this is set up)."""
        try:
            sid = (await self._bs.send("Target.attachToTarget", {"targetId": tid, "flatten": False}))["sessionId"]
            child = kids[sid] = _Child(self._bs, sid)
            self._children.append(child)
            self._watch_sockets(child, "shared_worker")
            await child.send("Network.enable")
        except (KeyError, TypeError, *CDP_ERRORS) as exc:
            print(f"[checkout-gate] shared worker's WebSocket frames not recorded: {str(exc)[:200]}")
        await self._quietly(self._bs.send("Target.detachFromTarget", {"sessionId": flat_sid}))

    def _watch_sockets(self, session: Any, kind: str) -> None:
        sockets: Dict[str, str] = {}

        def created(ev: dict) -> None:
            if len(sockets) < MAX_SOCKETS and isinstance(ev.get("url"), str):
                sockets[str(ev.get("requestId"))] = ev["url"]

        def sent(ev: dict) -> None:
            frame = ev.get("response") or {}
            data = frame.get("payloadData") if isinstance(frame.get("payloadData"), str) else ""
            limit = MAX_SCAN_BODY_BYTES
            try:
                if frame.get("opcode") == 2:
                    full = _cut_b64(data, limit + 1)
                else:
                    full = data[:limit + 1].encode("utf-8", "replace")
            except ValueError:
                full = b""
            body, cut = self._kept(full[:limit])
            rec = self._record(sockets.get(str(ev.get("requestId")), ""), "WEBSOCKET", body, kind,
                               "WebSocket", None)
            if cut or len(full) > limit:
                self._unread(rec)

        self._listen(session, "Network.webSocketCreated", created)
        self._listen(session, "Network.webSocketFrameSent", sent)

    # ---------- requests

    def _kept(self, body: bytes) -> Tuple[bytes, bool]:
        """(at most MAX_BODY_BYTES of ``body`` to keep, cut unsearched). The whole body is searched
        for the card first; when the card lies past the first MAX_BODY_BYTES, the kept bytes are a
        window around it, so card_hits finds it. With no card, a longer body is cut unsearched."""
        if len(body) <= MAX_BODY_BYTES:
            return body, False
        if not self.card:
            return body[:MAX_BODY_BYTES], True
        found = find_card(body, self.card)
        if found is None:
            return body[:MAX_BODY_BYTES], False
        start = max(0, min(found[1] - MAX_BODY_BYTES // 2, len(body) - MAX_BODY_BYTES))
        return body[start:start + MAX_BODY_BYTES], False

    def _unread(self, rec: GateRequest) -> None:
        rec.body_unread = True
        self.bodies_unread += 1

    def _record(self, url: str, method: str, body: bytes, kind: str, resource_type: str,
                headers: Any) -> GateRequest:
        url = url[:MAX_URL_CHARS]
        rec = GateRequest(url=url, method=method[:20], body=body, phase="after" if self._armed else "before",
                          target=kind, resource_type=str(resource_type)[:40],
                          method_override=_read_override(url, headers)[0])
        if len(self.requests) < self.max_requests:
            self.requests.append(rec)
        else:
            self.dropped += 1
        return rec

    async def _cached_host_allowed(self, host: str) -> bool:
        if host not in self._verdicts:  # one lookup per host, shared by concurrent requests
            self._verdicts[host] = asyncio.ensure_future(self.host_allowed(host))
        return await self._verdicts[host]

    async def _judge(self, session: Any, kind: str, ev: dict) -> None:
        """Check the host, record, then fail (blocked host, or non-safe once armed) or continue."""
        req = ev.get("request") or {}
        url = req.get("url") if isinstance(req.get("url"), str) else ""
        method = str(req.get("method") or "").upper()
        fail, host_blocked = True, False
        try:
            host_blocked = not await url_is_allowed(url, self._cached_host_allowed)
            armed = self._armed  # read after the await: a request paused before arm() is judged armed
            full, incomplete = _body(req)
            body, cut = self._kept(full)
            rec = self._record(url, method, body, kind, ev.get("resourceType") or "", req.get("headers"))
            if incomplete or cut or (not full and req.get("hasPostData") is True):
                self._unread(rec)
            # WordPress honours an override on any method; read from the whole URL, not the recorded cut
            unsafe = method not in SAFE_METHODS or _read_override(url, req.get("headers"))[1]
            fail = host_blocked or (armed and unsafe)
            if fail and armed and len(self.failed_after_arm) < self.max_requests:
                self.failed_after_arm.append(rec)
        except Exception as exc:  # never leave a request paused: fail it
            print(f"[checkout-gate] judging {url[:200]!r} failed, blocking: {exc!r}")
            fail = True
        try:
            if fail:
                await session.send("Fetch.failRequest", {"requestId": ev.get("requestId"), "errorReason": "BlockedByClient"})
                if host_blocked:
                    host = urlparse(url).hostname or url[:100]  # record only a block that happened
                    if host not in self.blocked_hosts:
                        self.blocked_hosts.append(host)
            else:
                await session.send("Fetch.continueRequest", {"requestId": ev.get("requestId")})
        except CDP_ERRORS as exc:  # the target or session is gone
            print(f"[checkout-gate] could not settle {url[:200]!r}: {str(exc)[:200]}")

    async def _browser_paused(self, ev: dict) -> None:
        """Browser-wide Fetch: judge a guarded shared worker's request or an unattributed one,
        continue a guarded frame's (judged on its own session) or another context's."""
        try:
            if self._ctx_id is None or self._closed:
                owner, attributed = "other", True
            else:
                owner, attributed = await self._owner(ev.get("frameId") or "")
        except Exception as exc:  # never leave a request paused
            print(f"[checkout-gate] attribution failed: {exc!r}")
            owner, attributed = "unknown", False
        if owner in ("frame", "other"):
            try:
                await self._bs.send("Fetch.continueRequest", {"requestId": ev.get("requestId")})
            except CDP_ERRORS as exc:
                print(f"[checkout-gate] could not continue: {str(exc)[:200]}")
            return
        if not attributed:
            req = ev.get("request") or {}
            self._fail(f"unattributed request ({owner}): {str(req.get('method'))[:10]} {str(req.get('url'))[:160]} "
                       f"frame={str(ev.get('frameId'))[:40]!r} type={str(ev.get('resourceType'))[:20]}")
        await self._judge(self._bs, owner, ev)

    async def _owner(self, frame: str) -> Tuple[str, bool]:
        """(owner, attributed). 'frame': a covered target, or an in-process frame a covered target's
        session reported; its own session judges it. 'shared_worker' and 'other' when known or
        re-checked. Anything else is judged here and unattributed: a guarded target whose session
        isn't confirmed or that the gate never saw attach ('page', 'iframe' or 'shared_worker'), an
        in-process frame of such a target, or an id nothing resolves ('unknown')."""
        if frame in self._covered or (frame in self._frames and self._frames[frame] in self._covered):
            return "frame", True
        for owner, ids in (("shared_worker", self._shared), ("other", self._others)):
            if frame in ids:
                return owner, True
        if not frame or frame in self._frames:  # an in-process frame of an uncovered target
            return "unknown", False
        try:
            info = (await asyncio.wait_for(self._bs.send("Target.getTargetInfo", {"targetId": frame}),
                                           LOOKUP_TIMEOUT_S))["targetInfo"]
        except (KeyError, TypeError, *CDP_ERRORS):
            info = None
        if info is not None:
            if info.get("browserContextId") not in (None, self._ctx_id):
                self._remember(self._others, frame)
                return "other", True
            if info.get("type") == "shared_worker":
                self._remember(self._shared, frame)
            return (info["type"] if info.get("type") in ("page", "iframe", "shared_worker") else "unknown"), False
        if frame in self._targets:  # a guarded target, now gone: no session can be shown to judge it
            return "unknown", False
        for session, target in list(self._frame_sessions):  # an in-process frame we haven't heard of yet
            try:
                tree = await asyncio.wait_for(session.send("Page.getFrameTree"), LOOKUP_TIMEOUT_S)
            except CDP_ERRORS:
                continue
            stack = [tree.get("frameTree") or {}]
            while stack:
                node = stack.pop()
                self._note_frame((node.get("frame") or {}).get("id"), target)
                stack.extend(node.get("childFrames") or [])
        if self._frames.get(frame) in self._covered:
            return "frame", True
        return "unknown", False
