"""CheckoutGate (checkout_gate.py): the order guard of the checkout test run.

The browser tests run full Chromium (`channel="chromium"`), where the gate_server's localhost
iframe runs out of process, and skip when it can't launch. They use `engine.launch_options`
without the SOCKS proxy, except the WebSocket and plain-page tests, which run the shipped shape:
a real EgressProxy at launch level, handed to the gate. The server's request log is the ground
truth. Each test uses its own context label, so the module-wide log can be shared.
"""
import asyncio
import base64
import time
from contextlib import asynccontextmanager
from urllib.parse import parse_qs, urlsplit

import pytest

from _support import GATE_GETS, GATE_POSTS, GATE_STARTUP, gate_server  # noqa: F401


async def allow_loopback(host):
    return host in ("127.0.0.1", "localhost")


async def allow_store_only(host):
    return host == "127.0.0.1"


def _label(url):
    return parse_qs(urlsplit(url).query).get("from", [""])[0]


@asynccontextmanager
async def _chromium(proxy_port=None):
    """Full Chromium with the engine's launch options; without proxy_port, minus the SOCKS proxy."""
    from playwright.async_api import Error as PlaywrightError
    from playwright.async_api import async_playwright
    from mandacaru.src.scanner.engine import launch_options

    async with async_playwright() as p:
        opts = launch_options(proxy_port or 0)
        if proxy_port is None:
            opts.pop("proxy")
        opts["channel"] = "chromium"
        try:
            browser = await p.chromium.launch(**opts)
        except PlaywrightError as exc:
            pytest.skip(f"full Chromium can't launch: {str(exc)[:200]}")
        try:
            yield browser
        finally:
            await browser.close()


async def _guarded(browser, url, host_allowed=allow_loopback, proxy=None):
    """A context with a gate, its page loading `url`: prepare, new_page, start, goto (as the engine will)."""
    from mandacaru.src.scanner.checkout_gate import CheckoutGate

    ctx = await browser.new_context(service_workers="block")
    gate = CheckoutGate(browser, ctx, host_allowed, proxy=proxy)
    await gate.prepare()
    page = await ctx.new_page()
    cdp = await gate.start(page)
    assert gate.cdp is cdp
    await page.goto(url, wait_until="domcontentloaded")
    return page, gate


async def _unguarded(browser, url):
    ctx = await browser.new_context(service_workers="block")
    page = await ctx.new_page()
    await page.goto(url, wait_until="domcontentloaded")
    return page


async def _ready(page):
    """Until the cross-site iframe has loaded and said so."""
    await asyncio.wait_for(page.evaluate("__ready"), 15)


async def _until(check, timeout=10.0):
    end = time.monotonic() + timeout
    while not check() and time.monotonic() < end:
        await asyncio.sleep(0.1)
    return check()


# ---------- the recording rules, from hand-made events (no browser) ----------

class FakeSession:
    def __init__(self):
        self.sent = []

    async def send(self, method, params=None):
        self.sent.append((method, params or {}))
        return {}


def _paused(rid, method, url, headers=None, **request):
    return {"requestId": rid, "resourceType": "Fetch", "frameId": "F",
            "request": dict(url=url, method=method, headers=headers or {}, **request)}


@pytest.mark.asyncio
async def test_gate_records_and_judges_paused_requests():
    from mandacaru.src.scanner.checkout_gate import MAX_BODY_BYTES, CheckoutGate

    gate = CheckoutGate(None, None, allow_loopback, max_requests=5)
    session = FakeSession()
    big = b"x" * (MAX_BODY_BYTES + 10)
    await gate._judge(session, "page", _paused("1", "POST", "http://127.0.0.1/a", postData="card=5555"))
    await gate._judge(session, "iframe", _paused("2", "POST", "http://127.0.0.1/b", postDataEntries=[
        {"bytes": base64.b64encode(b"part1-").decode()}, {"bytes": base64.b64encode(big).decode()}]))
    gate.arm()
    await gate._judge(session, "page", _paused("3", "POST", "http://127.0.0.1/wc/store/v1/checkout",
                                                {"X-HTTP-Method-Override": "PUT-AND-MUCH-MORE"}))
    await gate._judge(session, "page", _paused("4", "POST", "http://127.0.0.1/?_method=DELETE"))
    await gate._judge(session, "page", _paused("5", "GET", "http://127.0.0.1/after"))
    await gate._judge(session, "page", _paused("6", "POST", "http://evil.example/x"))  # policy: blocked host
    await gate._judge(session, "page", _paused("7", "HEAD", "http://127.0.0.1/over-cap"))

    a, b, put, delete, get = gate.requests
    assert (a.body, a.phase, a.target, a.method_override) == (b"card=5555", "before", "page", None)
    assert b.body == (b"part1-" + big)[:MAX_BODY_BYTES] and b.target == "iframe"
    assert (put.phase, put.method_override) == ("after", "PUT-AND-MU")  # cut to 10 characters
    assert delete.method_override == "DELETE"
    assert gate.dropped == 2  # the policy-blocked POST and the HEAD did not fit in max_requests=5
    assert [r.url for r in gate.failed_after_arm] == ["http://127.0.0.1/wc/store/v1/checkout",
                                                      "http://127.0.0.1/?_method=DELETE", "http://evil.example/x"]
    assert gate.blocked_hosts == ["evil.example"]
    verdicts = {p["requestId"]: m for m, p in session.sent}
    assert verdicts == {"1": "Fetch.continueRequest", "2": "Fetch.continueRequest", "3": "Fetch.failRequest",
                        "4": "Fetch.failRequest", "5": "Fetch.continueRequest", "6": "Fetch.failRequest",
                        "7": "Fetch.continueRequest"}
    assert all(p.get("errorReason", "BlockedByClient") == "BlockedByClient" for _m, p in session.sent)
    assert gate.confirmed is False  # never prepared or started


@pytest.mark.asyncio
async def test_gate_counts_bodies_it_could_not_read():
    """CDP says there is a body (hasPostData) but sends no bytes (a file-backed or streamed body):
    the request is recorded as unread and counted, so the report doesn't claim it was searched."""
    from mandacaru.src.scanner.checkout_gate import CheckoutGate

    gate = CheckoutGate(None, None, allow_loopback)
    session = FakeSession()
    await gate._judge(session, "page", _paused("1", "POST", "http://127.0.0.1/a", hasPostData=True))
    await gate._judge(session, "page", _paused("2", "POST", "http://127.0.0.1/b", hasPostData=True,
                                                postData="cc=1"))
    await gate._judge(session, "page", _paused("3", "POST", "http://127.0.0.1/c"))  # no body at all
    await gate._judge(session, "page", _paused("4", "POST", "http://127.0.0.1/d", hasPostData=True,
                                                postDataEntries=[{}]))  # an entry without bytes
    assert [r.body_unread for r in gate.requests] == [True, False, False, True]
    assert gate.bodies_unread == 2
    assert [m for m, _p in session.sent] == ["Fetch.continueRequest"] * 4  # still settled as before


@pytest.mark.asyncio
async def test_gate_finds_the_card_past_the_kept_bytes():
    """A skimmer pads its POST past MAX_BODY_BYTES and puts the card at the end: the gate searches
    the whole body before keeping MAX_BODY_BYTES of it, so card_hits still finds the number."""
    from mandacaru.src.scanner.card_match import card_hits
    from mandacaru.src.scanner.checkout_gate import MAX_BODY_BYTES, CheckoutGate

    card = "5555555555554444"
    padded = b"pad=" + b"x" * (MAX_BODY_BYTES * 2) + b"&cc=" + card.encode()
    gate = CheckoutGate(None, None, allow_loopback, card=card)
    session = FakeSession()
    await gate._judge(session, "page", _paused("1", "POST", "http://evil.example.test/c", hasPostData=True,
                                                postData=padded.decode()))
    await gate._judge(session, "page", _paused("2", "POST", "http://evil.example.test/d", hasPostData=True,
                                                postDataEntries=[{"bytes": base64.b64encode(padded).decode()}]))
    await gate._judge(session, "page", _paused("3", "POST", "http://evil.example.test/e", hasPostData=True,
                                                postData="pad=" + "y" * (MAX_BODY_BYTES * 2)))  # no card in it
    assert all(len(r.body) <= MAX_BODY_BYTES for r in gate.requests)
    hits, more = card_hits(gate.requests, card, "127.0.0.1")
    assert [h["url"] for h in hits] == ["http://evil.example.test/c", "http://evil.example.test/d"]
    assert hits[0]["class"] == "other" and card not in str(hits) and more == 0
    assert gate.bodies_unread == 0  # every byte was searched


@pytest.mark.asyncio
async def test_gate_counts_bodies_it_cut_unsearched():
    """A body the gate keeps only part of without having searched the rest (no card given, or a
    body past the search cap) and a partly-inline body are counted as unread."""
    from mandacaru.src.scanner import checkout_gate
    from mandacaru.src.scanner.checkout_gate import MAX_BODY_BYTES, CheckoutGate

    big = "x" * (MAX_BODY_BYTES + 10)
    gate = CheckoutGate(None, None, allow_loopback)  # no card: the cut part was never searched
    session = FakeSession()
    await gate._judge(session, "page", _paused("1", "POST", "http://127.0.0.1/a", hasPostData=True, postData=big))
    await gate._judge(session, "page", _paused("2", "POST", "http://127.0.0.1/b", hasPostData=True,
                                                postDataEntries=[{"bytes": base64.b64encode(b"cc=1").decode()},
                                                                 {}]))  # a file-backed second part
    assert [r.body_unread for r in gate.requests] == [True, True]
    assert gate.requests[1].body == b"cc=1"
    assert gate.bodies_unread == 2

    carded = CheckoutGate(None, None, allow_loopback, card="5555555555554444")
    orig = checkout_gate.MAX_SCAN_BODY_BYTES
    checkout_gate.MAX_SCAN_BODY_BYTES = MAX_BODY_BYTES * 2
    try:
        await carded._judge(session, "page", _paused("3", "POST", "http://127.0.0.1/c", hasPostData=True,
                                                     postData="x" * (MAX_BODY_BYTES * 3)))
    finally:
        checkout_gate.MAX_SCAN_BODY_BYTES = orig
    assert carded.requests[0].body_unread is True and carded.bodies_unread == 1


class FakeBrowserSession(FakeSession):
    """Answers Target.getTargetInfo from `targets`; any other id is "No target with given id found"."""

    def __init__(self, targets):
        super().__init__()
        self.targets = targets

    async def send(self, method, params=None):
        if method == "Target.getTargetInfo":
            if params["targetId"] not in self.targets:
                raise RuntimeError("No target with given id found")
            return {"targetInfo": self.targets[params["targetId"]]}
        return await super().send(method, params)


class FakeFrameSession(FakeSession):
    async def send(self, method, params=None):
        assert method == "Page.getFrameTree"
        return {"frameTree": {"frame": {"id": "PAGE"}, "childFrames": [{"frame": {"id": "SAME"}}]}}


@pytest.mark.asyncio
async def test_gate_attributes_browser_wide_requests():
    """The re-check of an unknown frameId: another context's target is continued untouched, a frame
    found in a covered target's frame tree is continued (its own session judges it), and a guarded
    target the gate never saw attach, one whose session isn't confirmed, or an id nothing resolves,
    is judged on the browser session, recorded, and clears `confirmed`."""
    from mandacaru.src.scanner.checkout_gate import CheckoutGate

    gate = CheckoutGate(None, None, allow_loopback)
    gate._prepared = gate._started = True
    gate._ctx_id = "G"
    gate._bs = FakeBrowserSession({"OTHER": {"type": "page", "browserContextId": "U"},
                                   "SW": {"type": "shared_worker", "browserContextId": "G"},
                                   "BARE": {"type": "iframe", "browserContextId": "G"}})
    gate._targets, gate._covered = {"PAGE", "BARE"}, {"PAGE"}  # BARE attached, but its Fetch never confirmed
    gate._frame_sessions = [(FakeFrameSession(), "PAGE")]
    for rid, frame in (("1", "OTHER"), ("2", "SAME")):
        await gate._browser_paused(dict(_paused(rid, "POST", "http://127.0.0.1/x"), frameId=frame))
    assert gate.confirmed is True and gate.requests == []
    assert (gate._frames.get("SAME"), "OTHER" in gate._others) == ("PAGE", True)

    gate.arm()
    await gate._browser_paused(dict(_paused("3", "POST", "http://127.0.0.1/sw"), frameId="SW"))
    await gate._browser_paused(dict(_paused("4", "GET", "http://127.0.0.1/nobody"), frameId=""))
    await gate._browser_paused(dict(_paused("5", "POST", "http://127.0.0.1/again"), frameId="SW"))
    await gate._browser_paused(dict(_paused("6", "POST", "http://127.0.0.1/bare"), frameId="BARE"))
    verdicts = {p["requestId"]: m for m, p in gate._bs.sent}
    assert verdicts == {"1": "Fetch.continueRequest", "2": "Fetch.continueRequest", "3": "Fetch.failRequest",
                        "4": "Fetch.continueRequest", "5": "Fetch.failRequest", "6": "Fetch.failRequest"}
    assert [(r.target, r.method) for r in gate.requests] == [
        ("shared_worker", "POST"), ("unknown", "GET"), ("shared_worker", "POST"), ("iframe", "POST")]
    # the worker's first request, the frameless GET, the uncovered iframe's POST
    assert gate.confirmed is False and len(gate.problems) == 3


@pytest.mark.asyncio
async def test_gate_fails_a_method_override_after_arming():
    """WordPress honours `_method` and X-HTTP-Method-Override on any method: a GET or HEAD that
    overrides to a non-safe method is an order once armed. Before arming it passes."""
    from mandacaru.src.scanner.checkout_gate import CheckoutGate

    gate = CheckoutGate(None, None, allow_loopback)
    session = FakeSession()
    order = "http://127.0.0.1/wp-json/wc/store/v1/checkout?_method=post"
    await gate._judge(session, "page", _paused("1", "GET", order))
    gate.arm()
    await gate._judge(session, "page", _paused("2", "GET", order))
    await gate._judge(session, "page", _paused("3", "HEAD", "http://127.0.0.1/x", {"x-http-method-override": "Delete"}))
    await gate._judge(session, "page", _paused("4", "GET", "http://127.0.0.1/x?_method=get"))
    await gate._judge(session, "page", _paused("5", "GET", "http://127.0.0.1/x", {"X_HTTP_METHOD_OVERRIDE": "POST"}))
    await gate._judge(session, "page", _paused("6", "GET", "http://127.0.0.1/x", {"X-HTTP_Method-Override": "POST"}))
    await gate._judge(session, "page", _paused("7", "GET", "http://127.0.0.1/x?x=1;_method=POST"))
    verdicts = {p["requestId"]: m for m, p in session.sent}
    assert verdicts == {"1": "Fetch.continueRequest", "2": "Fetch.failRequest", "3": "Fetch.failRequest",
                        "4": "Fetch.continueRequest", "5": "Fetch.failRequest", "6": "Fetch.failRequest",
                        "7": "Fetch.failRequest"}
    assert [(r.method, r.method_override) for r in gate.failed_after_arm] == [
        ("GET", "post"), ("HEAD", "Delete"), ("GET", "POST"), ("GET", "POST"), ("GET", "POST")]


OVERRIDE_CASES = [  # (query, X-HTTP-Method-Override or None, unsafe once armed, recorded override)
    ("_method=POST", "GET", True, "POST"),            # WordPress reads $_GET['_method'] before the header
    ("_method=GET&_method=POST", None, True, "POST"),  # PHP keeps the last duplicate key
    (".method=POST", None, True, "POST"),             # PHP turns `.` into `_`
    ("%20_method=put", None, True, "put"),            # leading spaces dropped
    ("_method%20=PATCH", None, False, None),          # a trailing space becomes `_`: `_method_`
    ("_method[]=POST", None, True, "POST"),           # an array named _method
    ("_method%00x=DELETE", None, True, "DELETE"),     # cut at the NUL
    ("_method=%20GET", None, True, " GET"),           # only an exact safe method is safe
    ("_method=", None, True, ""),
    ("", "DELETE", True, "DELETE"),
    ("_method=GET", None, False, "GET"),
    ("_method=head&x=1", "options", False, "options"),
    ("_method_x=POST", None, False, None),            # another name
    ("_method[x=POST", None, False, None),            # unmatched `[`: PHP registers `_method_x`
    ("", None, False, None),
    # arg_separator.input may include `;`: PHP then registers _method from either reading
    ("x=1;_method=POST", None, True, "POST"),
    ("x=1;_method=GET", None, False, "GET"),
    ("_method=GET;x=1", None, True, "GET;x=1"),       # the `&`-only reading's value isn't a safe method
]


@pytest.mark.parametrize("query, header, unsafe, recorded", OVERRIDE_CASES)
def test_method_override_is_read_as_wordpress_reads_it(query, header, unsafe, recorded):
    from mandacaru.src.scanner.checkout_gate import _read_override

    headers = {"X-HTTP-Method-Override": header} if header is not None else {}
    url = "http://127.0.0.1/wp-json/wc/store/v1/checkout" + ("?" + query if query else "")
    assert _read_override(url, headers) == (recorded, unsafe)


# WordPress reads $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE']; PHP builds that key by upper-casing the
# header name and turning `-` into `_`, so a server that passes underscores fills it from these too.
OVERRIDE_HEADER_CASES = [  # (request headers, unsafe once armed, recorded override)
    ({"X_HTTP_METHOD_OVERRIDE": "POST"}, True, "POST"),
    ({"X_HTTP_METHOD_OVERRIDE": "GET"}, False, "GET"),
    ({"X-HTTP_Method-Override": "POST"}, True, "POST"),
    ({"X-HTTP_Method-Override": "head"}, False, "head"),
    ({"x-http-method-override": "GET", "X_HTTP_METHOD_OVERRIDE": "PUT"}, True, "PUT"),  # every one counts
    ({"X-HTTP-Method-Override-X": "POST", "X_HTTP_METHOD": "POST"}, False, None),     # other names
]


@pytest.mark.parametrize("headers, unsafe, recorded", OVERRIDE_HEADER_CASES)
def test_method_override_header_names_are_read_as_php_keys_them(headers, unsafe, recorded):
    from mandacaru.src.scanner.checkout_gate import _read_override

    assert _read_override("http://127.0.0.1/wp-json/wc/store/v1/checkout", headers) == (recorded, unsafe)


class FakeParent:
    """A parent session for non-flattened children: answers each child command with an empty
    result, or refuses them all (`refuse`)."""

    def __init__(self, refuse=False):
        self.kids, self.refuse, self.handlers = {}, refuse, {}

    def on(self, event, handler):
        self.handlers[event] = handler

    async def send(self, method, params=None):
        if method == "Target.sendMessageToTarget":
            if self.refuse:
                raise RuntimeError("refused (test)")
            import json
            mid = json.loads(params["message"])["id"]
            kid = self.kids[params["sessionId"]]
            asyncio.get_running_loop().call_soon(kid.deliver, json.dumps({"id": mid, "result": {}}))
        return {}


def _reattach_gate():
    """F was a covered iframe target under the page; its session `old` is current."""
    from mandacaru.src.scanner.checkout_gate import CheckoutGate, _Child

    gate = CheckoutGate(None, None, allow_loopback)
    gate._prepared = gate._started = True
    gate._ctx_id = "G"
    gate._bs = FakeBrowserSession({"F": {"type": "iframe", "browserContextId": "G", "targetId": "F"}})
    old = _Child(FakeParent(), "old")
    old.target = "F"
    gate._targets, gate._covered = {"PAGE", "F"}, {"PAGE": object(), "F": old}
    gate._frames = {"INPROC": "F"}  # an in-process frame inside F
    return gate, old


async def _armed_post_verdicts(gate, frames=("F", "INPROC")):
    gate.arm()
    for i, frame in enumerate(frames):
        await gate._browser_paused(dict(_paused(f"r{i}", "POST", "http://127.0.0.1/order"), frameId=frame))
    return [m for m, p in gate._bs.sent if m.startswith("Fetch.")]


@pytest.mark.asyncio
@pytest.mark.parametrize("paused, refuse", [(False, True), (True, True), (False, False)],
                         ids=["arrives-running-setup-fails", "setup-fails", "arrives-running-setup-works"])
async def test_gate_reattached_target_loses_its_coverage(paused, refuse):
    """An OOPIF's target id is its frame id, so a frame can attach again under the same id. Its old
    coverage must not carry over: until the new session is confirmed (it arrived paused and its setup
    replied), its requests and its in-process frames' are judged on the browser session."""
    gate, _old = _reattach_gate()
    parent = FakeParent(refuse=refuse)
    gate._attached(parent, parent.kids, {"sessionId": "new", "waitingForDebugger": paused, "targetInfo": {
        "type": "iframe", "targetId": "F", "browserContextId": "G", "url": "http://localhost/frame.html"}})
    await asyncio.wait(list(gate._tasks), timeout=2)

    assert "F" not in gate._covered
    assert await _armed_post_verdicts(gate) == ["Fetch.failRequest", "Fetch.failRequest"]
    assert gate.confirmed is False


@pytest.mark.asyncio
async def test_gate_reattach_that_confirms_is_covered_again():
    gate, _old = _reattach_gate()
    parent = FakeParent()
    gate._attached(parent, parent.kids, {"sessionId": "new", "waitingForDebugger": True, "targetInfo": {
        "type": "iframe", "targetId": "F", "browserContextId": "G", "url": "http://localhost/frame.html"}})
    assert "F" not in gate._covered  # not until its setup replied
    await asyncio.wait(list(gate._tasks), timeout=2)

    assert gate._covered["F"] is parent.kids["new"]
    assert await _armed_post_verdicts(gate) == ["Fetch.continueRequest", "Fetch.continueRequest"]
    assert gate.confirmed is True, gate.problems


@pytest.mark.asyncio
async def test_gate_detached_session_loses_its_coverage():
    gate, old = _reattach_gate()
    parent = FakeParent()
    kids = gate._route(parent)
    kids["old"] = old
    parent.handlers["Target.detachedFromTarget"]({"sessionId": "old"})

    assert "F" not in gate._covered and old.alive is False
    assert await _armed_post_verdicts(gate) == ["Fetch.failRequest", "Fetch.failRequest"]
    assert gate.confirmed is False


# ---------- full Chromium ----------

@pytest.mark.asyncio
async def test_gate_attributes_unannounced_frames_by_frame_tree(gate_server, monkeypatch):
    """Without Page.frameAttached the browser-wide handler meets the same-site iframe and each iframe
    document request as unknown frame ids: the Page.getFrameTree re-check must attribute them."""
    from mandacaru.src.scanner.checkout_gate import CheckoutGate

    real = CheckoutGate._listen
    monkeypatch.setattr(CheckoutGate, "_listen", lambda self, session, event, handler: None
                        if event == "Page.frameAttached" else real(self, session, event, handler))
    async with _chromium() as browser:
        page, gate = await _guarded(browser, gate_server.top("tree", same=True))
        await _ready(page)
        assert await _until(lambda: set(GATE_STARTUP) <= gate_server.got("tree", "POST"))
        t_arm = time.monotonic()
        gate.arm()
        await page.evaluate("go()")
        assert await _until(lambda: set(GATE_GETS) <= gate_server.got("tree", "GET", after=t_arm))
        await asyncio.sleep(2.0)

        assert gate_server.got("tree", "POST", after=t_arm) == set()
        assert "samesite-iframe-fetch" in {_label(r.url) for r in gate.failed_after_arm}
        assert gate.confirmed is True, gate.problems


@pytest.mark.asyncio
async def test_gate_blocks_every_non_get_after_arming(gate_server):
    async with _chromium() as browser:
        page, gate = await _guarded(browser, gate_server.top("block", same=True))
        await _ready(page)
        assert await _until(lambda: set(GATE_STARTUP) <= gate_server.got("block", "POST"))
        t_arm = time.monotonic()
        gate.arm()
        assert gate.armed is True
        await page.evaluate("go()")
        assert await _until(lambda: set(GATE_GETS) <= gate_server.got("block", "GET", after=t_arm))
        await asyncio.sleep(2.0)  # the iframe's form is submitted 500 ms after "go"

        assert gate_server.got("block", "POST", after=t_arm) == set()
        assert gate.confirmed is True, gate.problems
        failed = {_label(r.url) for r in gate.failed_after_arm}
        assert set(GATE_POSTS) | {"samesite-iframe-fetch"} <= failed
        assert {r.target for r in gate.failed_after_arm} >= {"page", "iframe", "shared_worker"}
        assert all(r.phase == "after" and r.method == "POST" for r in gate.failed_after_arm)


@pytest.mark.asyncio
async def test_gate_records_start_up_posts_with_bodies(gate_server):
    async with _chromium() as browser:
        page, gate = await _guarded(browser, gate_server.top("record"))
        await _ready(page)
        assert await _until(lambda: set(GATE_STARTUP) <= gate_server.got("record", "POST"))
        await asyncio.sleep(0.5)

        posts = {_label(r.url): r for r in gate.requests if r.method == "POST"}
        for label in GATE_STARTUP:
            assert posts[label].phase == "before"
            assert posts[label].body == f"{label}-body".encode()
        # a dedicated worker's requests pause on its owning frame's session
        assert {label: posts[label].target for label in GATE_STARTUP} == {
            "main-startup": "page", "iframe-startup": "iframe", "iframe-worker-startup": "iframe",
            "shared-startup": "shared_worker"}
        assert gate.failed_after_arm == [] and gate.dropped == 0
        assert gate.confirmed is True, gate.problems


@pytest.mark.asyncio
async def test_gate_leaves_other_contexts_alone(gate_server):
    # An in-process frame of another context is no target and in none of the gate's frame trees, so
    # its requests can't be attributed: the gate records them, fails them closed once armed (non-safe
    # methods) and is unconfirmed. Every iframe's document request is made while the frame is still
    # in-process, so the second context alone makes the gate unconfirmed: the checkout runs in its
    # own browser. The unguarded page has no same-site iframe, so none of its POSTs is affected.
    async with _chromium() as browser:
        page, gate = await _guarded(browser, gate_server.top("g3", same=True))
        other = await _unguarded(browser, gate_server.top("u3"))
        await asyncio.gather(_ready(page), _ready(other))
        assert await _until(lambda: set(GATE_STARTUP) <= gate_server.got("g3", "POST")
                            and set(GATE_STARTUP) <= gate_server.got("u3", "POST"))
        t_arm = time.monotonic()
        gate.arm()
        await asyncio.gather(page.evaluate("go()"), other.evaluate("go()"))

        assert await _until(lambda: set(GATE_POSTS) <= gate_server.got("u3", "POST", after=t_arm)), \
            gate_server.got("u3", "POST", after=t_arm)
        assert gate_server.got("g3", "POST", after=t_arm) == set()
        seen = [r for r in gate.requests if r.url.endswith("ctx=u3")]
        assert [(r.method, r.target, r.resource_type, r.url.split("?")[0]) for r in seen] == [
            ("GET", "unknown", "Document", gate_server.cross + "/frame.html")]
        assert gate.confirmed is False
        assert any("frame.html?ctx=u3" in p for p in gate.problems), gate.problems


@pytest.mark.asyncio
async def test_gate_enforces_the_egress_policy(gate_server):
    async with _chromium() as browser:
        page, gate = await _guarded(browser, gate_server.top("policy"), host_allowed=allow_store_only)
        assert await _until(lambda: "main-startup" in gate_server.got("policy", "POST"))
        assert await _until(lambda: "localhost" in gate.blocked_hosts)
        await asyncio.sleep(1.0)

        assert gate_server.got("policy") == {"main-startup"}  # nothing from the iframe or its workers
        frame_doc = [r for r in gate.requests if r.url.startswith(gate_server.cross + "/frame.html")]
        assert frame_doc and frame_doc[0].method == "GET" and frame_doc[0].phase == "before"
        assert gate.failed_after_arm == []  # a policy block before arming is not an order-guard failure
        assert gate.confirmed is True, gate.problems


@pytest.mark.asyncio
async def test_gate_unconfirmed_when_a_target_ran_before_fetch(gate_server, monkeypatch):
    from mandacaru.src.scanner.checkout_gate import CheckoutGate

    real = CheckoutGate._arrived_paused
    # The spike's mode B0: the cross-site iframe reports it was already running when it attached.
    monkeypatch.setattr(CheckoutGate, "_arrived_paused",
                        lambda self, ev: False if ev["targetInfo"]["type"] == "iframe" else real(self, ev))
    async with _chromium() as browser:
        page, gate = await _guarded(browser, gate_server.top("b0"))
        assert gate.confirmed is True  # the page itself was set up on about:blank
        await _ready(page)
        assert gate.confirmed is False
        assert any("iframe" in p for p in gate.problems)
        assert await _until(lambda: set(GATE_STARTUP) <= gate_server.got("b0", "POST"))
        t_arm = time.monotonic()
        gate.arm()  # arming doesn't bring it back
        assert gate.confirmed is False
        # its requests pause on its own session and on the browser session, and both judge them
        await page.evaluate("go()")
        assert await _until(lambda: set(GATE_GETS) <= gate_server.got("b0", "GET", after=t_arm))
        await asyncio.sleep(2.0)
        assert gate_server.got("b0", "POST", after=t_arm) == set()


async def _armed_go(page, gate, server, ctx):
    """Wait for the start-up POSTs, arm, fire every sender; returns the arming time."""
    assert await _until(lambda: set(GATE_STARTUP) <= server.got(ctx, "POST"))
    t_arm = time.monotonic()
    gate.arm()
    await page.evaluate("go()")
    assert await _until(lambda: set(GATE_GETS) <= server.got(ctx, "GET", after=t_arm))
    await asyncio.sleep(2.0)  # the iframe's form is submitted 500 ms after "go"
    return t_arm


@pytest.mark.asyncio
async def test_gate_judges_an_unguarded_iframe_on_the_browser_session(gate_server, monkeypatch):
    """The iframe really arrives unguarded: its Fetch.enable fails, so its own session judges
    nothing. Its requests (and its worker's and form's) pause only on the browser session, where
    they must be judged, not continued as a known frame's."""
    from mandacaru.src.scanner.checkout_gate import CheckoutGate, _Child

    real = CheckoutGate._arm_frame_session

    async def no_fetch_in_iframes(self, session):
        if isinstance(session, _Child):
            raise RuntimeError("Fetch.enable refused (test)")
        return await real(self, session)

    monkeypatch.setattr(CheckoutGate, "_arm_frame_session", no_fetch_in_iframes)
    async with _chromium() as browser:
        page, gate = await _guarded(browser, gate_server.top("bare"))
        await _ready(page)
        t_arm = await _armed_go(page, gate, gate_server, "bare")

        assert gate_server.got("bare", "POST", after=t_arm) == set()
        failed = {_label(r.url): r.target for r in gate.failed_after_arm}
        assert {label: failed.get(label) for label in ("iframe-fetch", "iframe-beacon", "iframe-form",
                                                       "iframe-worker")} == dict.fromkeys(
            ("iframe-fetch", "iframe-beacon", "iframe-form", "iframe-worker"), "iframe")
        assert gate.confirmed is False


@pytest.mark.asyncio
async def test_gate_unconfirmed_when_an_event_handler_raises(gate_server, monkeypatch):
    from mandacaru.src.scanner.checkout_gate import CheckoutGate

    real, raised = CheckoutGate._attached, []

    def attached_then_raise(self, parent, kids, ev):
        real(self, parent, kids, ev)
        if not raised:
            raised.append(ev["targetInfo"]["type"])
            raise ValueError("handler bug (test)")

    monkeypatch.setattr(CheckoutGate, "_attached", attached_then_raise)
    async with _chromium() as browser:
        page, gate = await _guarded(browser, gate_server.top("raise"))
        await _ready(page)
        t_arm = await _armed_go(page, gate, gate_server, "raise")

        assert raised and gate.confirmed is False
        assert any("Target.attachedToTarget handler failed" in p for p in gate.problems), gate.problems
        assert gate_server.got("raise", "POST", after=t_arm) == set()


@pytest.mark.asyncio
async def test_gate_refuses_websockets_after_arming(gate_server):
    from mandacaru.src.scanner.egress_proxy import EgressProxy

    proxy = EgressProxy(allow_loopback)
    port = await proxy.start()
    try:
        async with _chromium(port) as browser:
            page, gate = await _guarded(browser, gate_server.top("ws6"), proxy=proxy)
            await _ready(page)
            assert await page.evaluate("openSocket('ws-pre').then((w) => !!w)") is True
            t_arm = time.monotonic()
            gate.arm()
            assert await page.evaluate("openSocket('ws-after').then((w) => !!w)") is False
            await page.evaluate("sockets()")  # page, iframe, the iframe's worker, the SharedWorker
            await asyncio.sleep(3.0)

            assert "ws-pre" in gate_server.got("ws6", "WS")
            assert gate_server.got("ws6", "WS", after=t_arm) == set()
            # refused, not blocked by the egress policy (which does block Chrome's own background hosts)
            assert not {"127.0.0.1", "localhost"} & set(proxy.blocked_hosts)
            assert gate.confirmed is True, gate.problems
    finally:
        await proxy.stop()


@pytest.mark.asyncio
async def test_gate_records_websocket_frames_before_arming(gate_server):
    async with _chromium() as browser:
        page, gate = await _guarded(browser, gate_server.top("ws7"))
        await _ready(page)
        assert await page.evaluate(
            "openSocket('ws7').then((w) => { window.__ws = w; w.send('MANDACARU-WS-PRE'); return !!w; })")

        def frames():
            return [r for r in gate.requests if r.method == "WEBSOCKET"]
        assert await _until(lambda: len(frames()) >= 1)  # phase is when the gate learns of the frame
        gate.arm()
        await page.evaluate("__ws.send('MANDACARU-WS-AFTER'); __ws.send(new Uint8Array([1, 2, 255]))")
        assert await _until(lambda: len(frames()) >= 3), frames()
        by_body = {r.body: r for r in frames()}
        pre = by_body[b"MANDACARU-WS-PRE"]
        assert (pre.phase, pre.target, pre.resource_type) == ("before", "page", "WebSocket")
        assert "/ws?from=ws7&ctx=ws7" in pre.url
        assert by_body[b"MANDACARU-WS-AFTER"].phase == "after"
        assert b"\x01\x02\xff" in by_body
        assert gate.failed_after_arm == []  # a frame on an open socket can't be failed, only recorded


@pytest.mark.asyncio
async def test_gate_records_websocket_frames_of_frames_and_workers(gate_server):
    async with _chromium() as browser:
        page, gate = await _guarded(browser, gate_server.top("ws8"))
        await _ready(page)
        await page.evaluate("sockets()")  # page, iframe, the iframe's worker, the SharedWorker
        want = {b"ws-main-frame": "page", b"ws-iframe-frame": "iframe", b"ws-iframe-worker-frame": "worker",
                b"ws-shared-frame": "shared_worker"}

        def frames():
            return {r.body: r.target for r in gate.requests if r.method == "WEBSOCKET"}
        assert await _until(lambda: set(want) <= set(frames())), frames()
        assert {body: frames()[body] for body in want} == want


@pytest.mark.asyncio
async def test_gate_stays_confirmed_on_a_plain_page(gate_server):
    """Requests the browser makes on its own (no frame) would be unattributed: watch for them in
    the shipped shape (launch-level proxy), over a plain page and a few quiet seconds."""
    from mandacaru.src.scanner.egress_proxy import EgressProxy

    proxy = EgressProxy(allow_loopback)
    port = await proxy.start()
    try:
        async with _chromium(port) as browser:
            page, gate = await _guarded(browser, gate_server.base + "/plain.html", proxy=proxy)
            await page.wait_for_load_state("load")
            await asyncio.sleep(5.0)
            assert gate.confirmed is True, gate.problems
            assert {r.target for r in gate.requests} == {"page"}
    finally:
        await proxy.stop()


@pytest.mark.asyncio
async def test_gate_close_releases_the_browser(gate_server):
    async with _chromium() as browser:
        page, gate = await _guarded(browser, gate_server.top("g9"))
        await _ready(page)
        gate.arm()
        await gate.close()
        await gate.close()  # idempotent

        other = await _unguarded(browser, gate_server.top("u9"))
        await _ready(other)
        assert await _until(lambda: set(GATE_STARTUP) <= gate_server.got("u9", "POST"))
        t = time.monotonic()
        await other.evaluate("go()")
        assert await _until(lambda: set(GATE_POSTS) <= gate_server.got("u9", "POST", after=t)), \
            gate_server.got("u9", "POST", after=t)

        # The page session is left as it was: the gate's own main frame is still judged (its iframe
        # and workers no longer are, which is why an armed gate is closed only after its context).
        await page.evaluate("go()")
        assert await _until(lambda: {"main-fetch", "main-beacon"} <= {_label(r.url) for r in gate.failed_after_arm})
        assert not {"main-fetch", "main-beacon"} & gate_server.got("g9", "POST", after=t)
