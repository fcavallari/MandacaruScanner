import asyncio
import base64
import concurrent.futures
import hashlib
import json
import logging
import html as htmllib
import os
import re
import threading
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, AsyncIterator, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urldefrag, urljoin, urlparse, urlsplit

from playwright.async_api import async_playwright, Browser, CDPSession, Response
from playwright.async_api import Error as PlaywrightError
from playwright.async_api import TimeoutError as PlaywrightTimeoutError

from .models import RedirectHop, ScanResult, REDIRECT_MECHANISMS
from ..intelligence.scorer import MandacaruScorer
from .profiles import CHECKOUT_DESKTOP, PROFILES
from .site_findings import CHECKOUT_PROFILE
from .static_analyzer import StaticAnalyst, SIGNATURE_MECHANISMS, MAX_CONTENT_CHARS
from .artifacts import ArtifactManager
from .behavior import BehaviorRecorder
from .card_match import card_hits, outbound_summary
from .card_read import CardReadWatcher, summarize_reads
from .card_watch import CARD_SELECTOR, CardWatcher, summarize as summarize_card_inputs
from .checkout_gate import CheckoutGate
from .checkout_scripts import script_list
from .eval_capture import EvalCapture
from .script_capture import LoadCaptures, build_load_captures
from .snippets import cut_snippet
from .yara_scan import (YARA_MECHANISM, ScriptCollector, collapse_per_rule, load_rules, scan_buffers,
                        MAX_BUFFER_BYTES, MAX_FRAMES)
from .page_source import is_threat, prune_page_sources, write_page_source
from .wordpress_html import extract_components as wordpress_html_components
from .egress_proxy import EgressProxy
from .netguard import HostCheck, host_is_public, url_is_allowed
from .script_trace import ScriptTracer, find_injections
from .page_picker import extract_links
from .challenge import challenge_vendor, looks_like_challenge, refused_status
from .woo import looks_like_woocommerce, woocommerce_version

if TYPE_CHECKING:
    from .checkout_check import CheckoutDriver

try:  # Celery's soft time limit; the scanner also runs (in tests) without Celery installed
    from billiard.exceptions import SoftTimeLimitExceeded
except ImportError:  # pragma: no cover
    class SoftTimeLimitExceeded(Exception):  # type: ignore[no-redef]
        """Never raised: stands in when Celery isn't installed."""

logger = logging.getLogger(__name__)

# (profile, page URL, final URL, captures): where a load's kept scripts go as it ends.
ScriptSink = Callable[[str, str, Optional[str], LoadCaptures], None]
# How long a finished load waits for the script sink (the worker's Postgres write) before it goes on
# without it: a stalled database must not hold an already-scored load until the job's time limit
# fails it. The write itself can't be cancelled; its thread finishes or fails on its own (the sink's
# own session has lock and statement timeouts).
SINK_TIMEOUT_S = 20.0
# The same wait after a failed or cancelled load. Shorter, because that wait blocks the event loop
# (the cancelled task gets no further await) and a survey's budget cut runs up to 6 of them one
# after another: 150 s budget + 10 s grace + 6 x 5 s stays under the site task's 240 s soft limit.
SINK_FAILURE_WAIT_S = 5.0

# --block-new-web-contents: window.open / popups would load in a new target that the
# page's CDP session does not intercept, so forbid them outright. Chrome still reports each
# attempt as Page.windowOpen, which is how popups are recorded (see "popup_open" below).
# WebRTC never uses the proxy; this policy disables its direct UDP paths.
CHROMIUM_ARGS = [
    "--block-new-web-contents",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--force-webrtc-ip-handling-policy",
]


# After `load`, how long to wait for the network to go quiet before analysing anyway.
SETTLE_MS = 3000
# Cap on the landing-page screenshot so one stuck paint can't eat the whole job.
SCREENSHOT_TIMEOUT_MS = 10000
# Site mode: how long to wait for the served main document's body (as ScriptCollector.drain).
SERVED_BODY_TIMEOUT_S = 5.0
# Site mode: how long counting the card inputs on the settled page may take.
CARD_COUNT_TIMEOUT_S = 5.0
# After the landing is analysed, one click on an empty spot of the page: popunder scripts
# open their ad on the visitor's first click, which a load-only scan never sees.
CLICK_SETTLE_MS = 1500
# A page can call window.open in a loop; keep the first few, count the rest.
MAX_POPUP_HOPS = 10
# Stored URLs from the page are attacker-controlled; bound them.
MAX_EVIDENCE_URL = 2048

# Finds a point to click that is not a link or control, so the click only reaches
# document-level listeners (where popunder and click-hijack scripts sit). Returns null if
# every candidate lands on something interactive. Runs in the page, so a hostile page can
# lie; the worst case is a click on a link, which is then recorded like any navigation.
# Coordinates are the page's CSS pixels, the space page.mouse.click uses; on a mobile page
# with no viewport meta that is the ~980px layout width, wider than the device viewport.
NEUTRAL_POINT_JS = """() => {
  const W = innerWidth, H = innerHeight;
  const sel = 'a,button,input,select,textarea,label,summary,iframe,video,audio,[onclick],[role=button],[role=link],[contenteditable]';
  const pts = [[.5,.5],[.5,.25],[.25,.5],[.75,.5],[.5,.75],[.1,.9],[.9,.1],[.05,.05]];
  for (const [fx, fy] of pts) {
    const x = Math.round(W * fx), y = Math.round(H * fy);
    const el = document.elementFromPoint(x, y);
    if (el && !el.closest(sel)) return [x, y, W, H];
  }
  return null;
}"""

# Browser-call failures that are expected on hostile pages: log and carry on. Anything else
# (a bug, Celery's SoftTimeLimitExceeded) must propagate out of scan().
BROWSER_ERRORS = (PlaywrightError, asyncio.TimeoutError)


def served_woocommerce_version(served: Optional[bytes]) -> Optional[dict]:
    """``woo.woocommerce_version`` of the served main-frame body only; None without one (the
    rendered DOM is never read for it: the page's own scripts can write a generator tag)."""
    return woocommerce_version(served.decode("utf-8", "replace")) if served is not None else None


# The checkout test run's own browser only: navigator.webdriver false, as in a shopper's Chrome.
# Skimmers that stay quiet for automated browsers test it first (woo field run, 2026-12-09).
CHECKOUT_ARGS = ["--disable-blink-features=AutomationControlled"]


def launch_options(proxy_port: int, checkout: bool = False) -> dict:
    """Keyword arguments for chromium.launch().

    BROWSER_CHANNEL selects the browser. Empty (default): Playwright's bundled Chromium,
    which is cut ahead of Chrome's release and only re-patched when Playwright itself
    releases. "chrome" (or "msedge"): the branded stable channel installed on the machine
    (`playwright install chrome`), which gets Chrome's security builds the day Google
    ships them. The Docker image sets it; local development usually leaves it unset.
    """
    opts = dict(
        headless=True, args=CHROMIUM_ARGS + (CHECKOUT_ARGS if checkout else []), chromium_sandbox=True,
        proxy={"server": f"socks5://127.0.0.1:{proxy_port}"},
    )
    channel = os.environ.get("BROWSER_CHANNEL", "").strip()
    if channel:
        opts["channel"] = channel
    return opts


_browser_logged = False


def _log_browser_once(browser) -> None:
    """One line per worker process saying which build is actually scanning (see V9 in the review)."""
    global _browser_logged
    if not _browser_logged:
        _browser_logged = True
        channel = os.environ.get("BROWSER_CHANNEL", "").strip() or "bundled chromium"
        print(f"[engine] browser: {browser.version} ({channel})")

# CDP Page.frameRequestedNavigation `reason` -> hop mechanism. The first three are
# redirects; every other reason (anchorClick, formSubmission*, reload, other, ...) is an
# informational "client_navigation".
NAVIGATION_MECHANISMS = {
    "scriptInitiated": "js_location",
    "metaTagRefresh": "meta_refresh",
    "httpHeaderRefresh": "meta_refresh",
}


# Page-content signals for the scorer. The page is attacker-controlled: every quantifier is bounded
# and the input is capped at MAX_CONTENT_CHARS.
_TITLE_RE = re.compile(r"<title\b[^>]{0,200}>([^<]{0,1000})", re.IGNORECASE)
_PASSWORD_INPUT_RE = re.compile(r"<input[^>]{0,500}type\s*=\s*['\"]?password", re.IGNORECASE)
_FORM_RE = re.compile(r"<form\b", re.IGNORECASE)
HTML_CONTENT_TYPES = ("text/html", "application/xhtml")


def extract_page_signals(content: str) -> dict:
    """Title, password-input count and form count of a captured HTML document."""
    content = content[:MAX_CONTENT_CHARS]
    m = _TITLE_RE.search(content)
    title = " ".join(htmllib.unescape(m.group(1)).split())[:200] if m else ""
    return {
        "title": title,
        "password_inputs": len(_PASSWORD_INPUT_RE.findall(content)),
        "forms": len(_FORM_RE.findall(content)),
    }


@dataclass
class LoadOptions:
    """How _scan_in_context() loads one page. Without options it is the URL probe's load.

    shot_dir: screenshot folder relative to the task folder (default: screenshots/ or
    profiles/<name>/). full_page: full-page screenshot, else the viewport. site: also
    capture what the site check needs (served HTML, links, script initiators, per-buffer
    YARA, challenge detection). checkout: the checkout test run's driver (checkout_check.py);
    opt-in, the only way a load touches a cart. See _scan_in_context.
    """
    shot_dir: Optional[str] = None
    full_page: bool = True
    site: bool = False
    checkout: Optional["CheckoutDriver"] = None


class EgressGuard:
    """Second egress layer: fails HTTP requests whose host isn't public, including redirect hops.

    Playwright's page.route() is not re-invoked for redirects, so this uses CDP
    Fetch interception at the request stage, which pauses each hop individually. It is
    attached to the page's own CDP session only, so it sees the main frame, same-process
    iframes and the dedicated workers the main frame starts. It does not see cross-site
    iframes that run out of process (Chrome and full Chromium; chrome-headless-shell keeps
    them in process), their workers, SharedWorkers or WebSockets (checkout spike Q5,
    docs/checkout-spike-findings.md). EgressProxy, at launch level, covers all browser
    traffic, so the egress policy holds there too; only this layer's per-URL
    ERR_BLOCKED_BY_CLIENT and blocked-host record are missing for those requests.
    See netguard.py for the policy.
    """

    def __init__(self, cdp: CDPSession, host_allowed: HostCheck):
        self.cdp = cdp
        self.host_allowed = host_allowed
        self.blocked_hosts: List[str] = []
        self._verdicts: Dict[str, "asyncio.Future[bool]"] = {}
        self._tasks: Set[asyncio.Task] = set()  # strong refs; asyncio only keeps weak ones

    async def start(self) -> None:
        self.cdp.on("Fetch.requestPaused", self._on_paused)
        await self.cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})

    def _on_paused(self, event: dict) -> None:
        task = asyncio.ensure_future(self._handle(event))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _cached_host_allowed(self, host: str) -> bool:
        if host not in self._verdicts:  # one lookup per host per scan, shared by concurrent requests
            self._verdicts[host] = asyncio.ensure_future(self.host_allowed(host))
        return await self._verdicts[host]

    async def _handle(self, event: dict) -> None:
        request_id = event["requestId"]
        url = event.get("request", {}).get("url", "")
        try:
            allowed = await url_is_allowed(url, self._cached_host_allowed)
        except Exception as exc:  # never leave a request paused (it would hang until timeout)
            print(f"[egress-guard] check failed for {url[:200]!r}, blocking: {exc}")
            allowed = False
        try:
            if allowed:
                await self.cdp.send("Fetch.continueRequest", {"requestId": request_id})
            else:
                await self.cdp.send("Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByClient"})
                host = urlparse(url).hostname or url[:100]  # record only a block that happened
                if host not in self.blocked_hosts:
                    self.blocked_hosts.append(host)
        except Exception as exc:  # page / session already closed
            print(f"[egress-guard] could not settle paused request {url[:200]!r}: {exc}")


def _eval_stage_entry(stage) -> dict:
    """The report-sized record of one runtime-built script: snippets and markers, never the body."""
    return {
        "caller": stage.caller_url[:300],
        "caller_line": stage.caller_line,
        "length": stage.length if stage.oversized else len(stage.source),
        "markers": list(stage.markers),
        "context": cut_snippet(stage.source, 0, 0),
        "oversized": stage.oversized,
        "yara_matched": False,  # site mode fills it in from the per-buffer YARA matches
        "sha256": None if stage.oversized else hashlib.sha256(stage.source).hexdigest(),  # the kept body
    }


def _kept_sources(site: bool) -> Tuple[str, ...]:
    """The YARA buffer sources whose bytes are a kept body (script_capture): script bodies, runtime
    stages and the load's document, which is the served HTML in a survey and the rendered DOM in a
    probe. Frame documents are never kept."""
    return ("script", "eval", "served") if site else ("script", "eval", "page")


def _add_mark(marks: Dict[str, List[str]], sha256: Optional[str], *added: str) -> None:
    """What the scanner found on a kept body, by its hash, each mark once (script_capture's
    ``scanner_marks``)."""
    if not sha256:
        return
    have = marks.setdefault(sha256, [])
    for mark in added:
        if mark not in have:
            have.append(mark)


def _scanner_marks(yara_matches: List[dict], stage_entries: List[dict], injections: List[dict]) -> Dict[str, List[str]]:
    """The marks of each kept body: ``yara:<rule>`` for a rule that matched it, ``runtime_code``
    for runtime-built code with obfuscator markers, ``injection`` for an obfuscated injector or the
    obfuscated script it loaded, and ``obfuscator:<marker>`` for the markers behind those."""
    marks: Dict[str, List[str]] = {}
    for match in yara_matches:
        _add_mark(marks, match.get("sha256"), "yara:{}".format(match.get("rule")))
    for entry in stage_entries:
        if entry.get("markers"):
            _add_mark(marks, entry.get("sha256"), "runtime_code",
                      *("obfuscator:{}".format(m) for m in entry["markers"]))
    for inj in injections:
        if inj.get("body_markers"):
            _add_mark(marks, inj.get("body_sha256"), "injection",
                      *("obfuscator:{}".format(m) for m in inj["body_markers"]))
        if inj.get("initiator_kind") == "script" and inj.get("markers"):
            _add_mark(marks, inj.get("initiator_sha256"), "injection",
                      *("obfuscator:{}".format(m) for m in inj["markers"]))
    return marks


async def _document_charset(cdp: Any, frame_id: str) -> Optional[str]:
    """``document.characterSet`` of the main frame, read in a fresh isolated world, where the
    page's own scripts can't redefine the getter: how the browser decoded the served HTML.
    None when it can't be read."""
    world = await cdp.send("Page.createIsolatedWorld", {"frameId": frame_id, "worldName": "mandacaru-charset"})
    context = world.get("executionContextId") if isinstance(world, dict) else None
    if not isinstance(context, int):
        return None
    out = await cdp.send("Runtime.evaluate", {"expression": "document.characterSet", "contextId": context,
                                              "returnByValue": True})
    value = out.get("result", {}).get("value") if isinstance(out, dict) else None
    return value[:40] if isinstance(value, str) else None


async def _served_body(resp: Response) -> Tuple[Optional[bytes], Optional[int]]:
    """The HTML body of a main-frame navigation response, capped, and its length before the cap;
    (None, None) when it isn't HTML, is too large to pull, or the browser can't give it any more."""
    headers = resp.headers
    raw_type = (headers.get("content-type") or "").split(";")[0].strip().lower()
    if raw_type and not raw_type.startswith(HTML_CONTENT_TYPES):
        return None, None
    try:
        length = int(headers.get("content-length") or 0)
    except ValueError:
        length = 0
    if length > MAX_BUFFER_BYTES * 4:  # don't pull a huge body just to truncate it
        return None, None
    try:
        # Bounded: a document that streams forever never finishes its body.
        body = await asyncio.wait_for(resp.body(), SERVED_BODY_TIMEOUT_S)
    except BROWSER_ERRORS as e:
        print(f"[engine] served body unavailable: {str(e)[:200]}")
        return None, None
    return body[:MAX_BUFFER_BYTES], len(body)


def _document_capture(url: str, data: bytes, original: Optional[int] = None) -> Tuple[str, bytes, Optional[int]]:
    """``(url, body, cut_from)`` of a load's document for script_capture: the body cut at
    MAX_BUFFER_BYTES, the scanner's limit for one document, and its original length when cut."""
    original = len(data) if original is None else original
    return url, data[:MAX_BUFFER_BYTES], (original if original > MAX_BUFFER_BYTES else None)


class MandacaruEngine:
    def __init__(self, max_hops=10, timeout_ms=30000, task_id="default",
                 host_allowed: Optional[HostCheck] = None, script_sink: Optional[ScriptSink] = None):
        self.max_hops = max_hops
        # Called once per load, as it ends (also after a failure or a cancel part-way), with the
        # load's profile, page URL, final URL and LoadCaptures: the worker's script store.
        self.script_sink = script_sink
        self.timeout_ms = timeout_ms
        self.scorer = MandacaruScorer()
        self.analyst = StaticAnalyst()
        self.artifacts = ArtifactManager()
        # Root artifact folder injected via task_id in constructor or runner
        self.task_id = task_id
        # Egress policy for every browser request; injectable so tests can allow a local server.
        self.host_allowed: HostCheck = host_allowed or host_is_public
        self.yara_rules = None  # set per scan from YARA_RULES_DIR (yara_scan.load_rules)
        # Each open browser_session()'s egress proxy, by browser: a checkout load hands it to its
        # CheckoutGate, whose arm() stops new WebSocket connections there.
        self.session_proxies: Dict[Any, EgressProxy] = {}

    async def scan(self, target_url: str, profile_name="default", compare: bool = False) -> ScanResult:
        """Scan target_url in the requested profile and return its scored result.

        With compare=True every other profile loads the URL too, each in its own browser
        context (own cookies and storage) in the same browser, all in parallel so the job
        takes about as long as one scan. The scorer then compares where each profile landed
        (cloaking, see MandacaruScorer.combine). The requested profile stays the job's chain;
        the others are summarized in metadata["variants"]. Contexts share one egress IP, so
        only user-agent, viewport and referrer cloaking can show up, not IP or geo cloaking.
        """
        if profile_name not in PROFILES:
            profile_name = "default"
        task_folder = self.artifacts.create_task_folder(self.task_id)
        names = [profile_name] + ([n for n in PROFILES if n != profile_name] if compare else [])

        try:
            async with self.browser_session() as (browser, proxy):
                outcomes = await asyncio.gather(
                    *(self._scan_in_context(browser, target_url, name, task_folder, primary=(i == 0))
                      for i, name in enumerate(names)),
                    return_exceptions=True,
                )

            # The requested profile is the job: any error there fails it. A comparison profile may
            # fail on a hostile page (browser errors only); anything else (a bug, Celery's
            # SoftTimeLimitExceeded) still propagates.
            for outcome in outcomes:
                if isinstance(outcome, BaseException) and not isinstance(outcome, BROWSER_ERRORS):
                    raise outcome
            if isinstance(outcomes[0], BaseException):
                raise outcomes[0]

            result = outcomes[0]
            # The proxy is shared, so its blocks can't be told apart per profile; they go on the job.
            blocked = list(dict.fromkeys(result.metadata.pop("guard_blocked_hosts", []) + proxy.blocked_hosts))
            if blocked:
                result.metadata["blocked_hosts"] = blocked
            self.scorer.score(result)
            threat = is_threat(result)
            if compare:
                variants: Dict[str, object] = {}
                for name, outcome in zip(names[1:], outcomes[1:]):
                    if isinstance(outcome, BaseException):
                        variants[name] = str(outcome).replace("\x00", "").strip()[:256]
                        continue
                    own_blocked = outcome.metadata.pop("guard_blocked_hosts", [])
                    if own_blocked:
                        outcome.metadata["blocked_hosts"] = own_blocked
                    self.scorer.score(outcome)
                    threat = threat or is_threat(outcome)
                    variants[name] = outcome
                self.scorer.combine(result, profile_name, variants)
                threat = threat or is_threat(result)  # cloaking can lift the combined score
        except BaseException:
            await asyncio.to_thread(prune_page_sources, task_folder, set())  # a failed job keeps none
            raise
        # A threat keeps every profile's page source (cloaking shows in their differences); else none.
        keep = {o.metadata["page_source"] for o in outcomes
                if isinstance(o, ScanResult) and o.metadata.get("page_source")} if threat else set()
        await asyncio.to_thread(prune_page_sources, task_folder, keep)
        result.metadata["artifact_manifest"] = self.artifacts.get_task_manifest(self.task_id)
        return result

    @asynccontextmanager
    async def browser_session(self, checkout: bool = False) -> AsyncIterator[Tuple[Browser, EgressProxy]]:
        """One browser behind its own egress proxy, closed (browser, then proxy) on exit.

        Also loads the YARA rules into self.yara_rules for the loads run in the session.
        ``checkout``: the checkout test run's own session, launched with ``CHECKOUT_ARGS``.
        """
        # Compiled once per worker process; None when YARA_RULES_DIR is unset (scanning off).
        self.yara_rules = await asyncio.to_thread(load_rules)
        async with async_playwright() as p:
            # Launch-level SOCKS5 proxy: Playwright then maps every hostname to NOTFOUND in
            # Chromium's own resolver, so names reach the proxy, which resolves and pins them.
            proxy = EgressProxy(self.host_allowed)
            proxy_port = await proxy.start()
            try:
                browser = await p.chromium.launch(**launch_options(proxy_port, checkout=checkout))
            except BaseException:
                await proxy.stop()
                raise
            _log_browser_once(browser)
            self.session_proxies[browser] = proxy
            try:
                yield browser, proxy
            finally:
                self.session_proxies.pop(browser, None)
                try:
                    await browser.close()
                finally:
                    await proxy.stop()

    async def _scan_in_context(self, browser, target_url: str, profile_name: str,
                               task_folder: str, primary: bool,
                               options: Optional[LoadOptions] = None) -> ScanResult:
        """One load (``_load_in_context``), whose kept scripts then go to ``script_sink``: from the
        result when the load finished, else from what it held when it failed or was cancelled. The
        sink can't change the load's result: what it raises is logged, never passed on (except
        ``SoftTimeLimitExceeded``), and the load waits for it only ``SINK_TIMEOUT_S`` (after a
        failure, ``SINK_FAILURE_WAIT_S``)."""
        if self.script_sink is None:
            return await self._load_in_context(browser, target_url, profile_name, task_folder, primary, options)
        profile = CHECKOUT_PROFILE if options is not None and options.checkout is not None else profile_name
        held: List[Callable[[], LoadCaptures]] = []
        try:
            result = await self._load_in_context(browser, target_url, profile_name, task_folder, primary, options,
                                                 captures_ref=held)
        except BaseException:
            if held:  # without an await: a cancelled task gets no further one
                self._sink_after_failure(profile, target_url, held[0])
            raise
        captures = result._script_captures
        if captures is not None or held:
            stored = self._start_sink(profile, target_url, result.final_url,
                                      (lambda: captures) if captures is not None else held[0])
            try:
                await asyncio.wait_for(asyncio.wrap_future(stored), SINK_TIMEOUT_S)
            # asyncio's own class on 3.9 (not the builtin), and one of BROWSER_ERRORS: caught here, or a
            # slow sink would read as a browser failure of a finished load
            except asyncio.TimeoutError:
                logger.warning("Script sink still running after %ss for %s (%s); the load goes on without it",
                               SINK_TIMEOUT_S, target_url, profile)
            result._script_captures = None  # stored: a survey's other loads needn't keep the bodies alive
        return result

    def _start_sink(self, profile: str, page_url: str, final_url: Optional[str],
                    make_captures: Callable[[], LoadCaptures]) -> "concurrent.futures.Future[None]":
        """``_sink_load`` in a daemon thread of its own, whose future the caller waits on for a bounded
        time. Not ``asyncio.to_thread``: an abandoned call would keep a slot of the loop's small default
        executor, and stalled sinks (a compare probe has 6) would then queue the load's own
        ``to_thread`` work behind them; a daemon thread also never holds up the process's exit."""
        done: "concurrent.futures.Future[None]" = concurrent.futures.Future()

        def run() -> None:
            # Running from here on, so a waiter that gives up can't cancel the future under us (its
            # set_result would raise); the write goes ahead either way.
            running = done.set_running_or_notify_cancel()
            try:
                self._sink_load(profile, page_url, final_url, make_captures)
            except BaseException as e:  # only SoftTimeLimitExceeded gets out of _sink_load
                if running:
                    done.set_exception(e)
                return
            if running:
                done.set_result(None)

        threading.Thread(target=run, name="script-sink", daemon=True).start()
        return done

    def _sink_after_failure(self, profile: str, page_url: str, make_captures: Callable[[], LoadCaptures]) -> None:
        """The sink for a load that failed or was cancelled part-way, waited on (blocking, no await)
        for at most ``SINK_FAILURE_WAIT_S``. The captures are built here, on the loop's thread: they
        read the load's live collector and eval state, which the loop tears down once this returns,
        so a thread still running after the wait must hold only the finished captures."""
        try:
            captures = make_captures()
        except SoftTimeLimitExceeded:
            raise  # the job's own deadline, not the sink's failure
        except Exception:
            logger.exception("Script sink failed for %s (%s)", page_url, profile)
            return
        try:
            # SoftTimeLimitExceeded, raised by the signal on this (the main) thread, interrupts the wait.
            self._start_sink(profile, page_url, None, lambda: captures).result(timeout=SINK_FAILURE_WAIT_S)
        except concurrent.futures.TimeoutError:
            logger.warning("Script sink still running after %ss for %s (%s); the load goes on without it",
                           SINK_FAILURE_WAIT_S, page_url, profile)

    def _sink_load(self, profile: str, page_url: str, final_url: Optional[str],
                   make_captures: Callable[[], LoadCaptures]) -> None:
        try:
            self.script_sink(profile, page_url, final_url, make_captures())
        except SoftTimeLimitExceeded:
            raise  # the job's own deadline, not the sink's failure
        except Exception:
            logger.exception("Script sink failed for %s (%s)", page_url, profile)

    async def _load_in_context(self, browser, target_url: str, profile_name: str,
                               task_folder: str, primary: bool,
                               options: Optional[LoadOptions] = None,
                               captures_ref: Optional[List[Callable[[], LoadCaptures]]] = None) -> ScanResult:
        """Load target_url once in a fresh context for one profile. Unscored; scan() scores.

        The requested profile's screenshot goes to screenshots/ (the dashboard's landing
        shot); comparison profiles write to profiles/<name>/; options.shot_dir overrides
        both. Every load collects script bodies and traces script initiators: metadata gets
        "injections" (find_injections) and, when any, "flagged_scripts" (the script responses
        the CDN refused as malware, yara_scan.ScriptCollector.flagged). With options.site,
        metadata also gets main_status, served_bytes, links, script_requests, challenge and
        card_inputs (card_watch.summarize), and YARA keeps one finding per buffer (the served
        HTML first, as source "served").

        With options.checkout (a CheckoutDriver, the checkout test run; site mode), the load is the
        run: driver.prepare(ctx) runs first, before any page exists, and when it returns False
        nothing is navigated and the result (final_url target_url) carries metadata["checkout"]
        (the driver's record, `stopped` set) and checkout_prepare_only. Otherwise a CheckoutGate
        replaces EgressGuard for this context (prepared before new_page, started on about:blank,
        its page session the load's CDP session), a CardReadWatcher attaches after the
        BehaviorRecorder, goto loads driver.checkout_url, driver.exercise(page, cdp, gate,
        main_frame_id) runs after the settle, the click probe is skipped, and
        metadata["checkout_requests"] holds the gate's requests reduced to card_match.card_hits
        plus counts (never a body). metadata["card_reads"] is card_read.summarize_reads of the
        watcher's events (record["card_reads_incomplete"] when some were dropped), and
        metadata["checkout_scripts"] / ["checkout_scripts_more"] are checkout_scripts.script_list
        of the tracer's records with the collected bodies' hashes (driver.method_from marks the
        records after the first method selection). The context closes before gate.close().
        """
        driver = options.checkout if options is not None else None
        # The checkout run plays a Windows shopper (profiles.CHECKOUT_DESKTOP) in the store's time zone.
        profile = CHECKOUT_DESKTOP if driver is not None else PROFILES[profile_name]
        result = ScanResult(target_url=target_url)
        result.metadata["profile"] = profile_name
        intercepted: List[RedirectHop] = []
        site = bool(options and options.site)
        if driver is not None and driver.host_allowed is None:
            driver.host_allowed = self.host_allowed  # the cart and checkout URLs keep to the scan's policy
        if options is not None and options.shot_dir:
            shot_dir = os.path.join(task_folder, options.shot_dir)
        else:
            shot_dir = os.path.join(task_folder, "screenshots" if primary else os.path.join("profiles", profile_name))
        full_page = options.full_page if options is not None else True
        os.makedirs(shot_dir, exist_ok=True)

        final_url = target_url
        redirect_count = 0
        content_type = ""  # Content-Type of the main frame's last 2xx navigation response
        main_status: Optional[int] = None  # the last main-frame navigation status (every mode)
        served_resp: Optional[Response] = None  # site mode: the last non-3xx one
        served: Optional[bytes] = None  # its body (capped)
        served_length: Optional[int] = None  # the body's length before the cap
        tracer: Optional[ScriptTracer] = None
        links: List[str] = []

        # Set viewport and mobile emulation from profile
        context_options: Dict[str, Any] = {}
        if driver is not None:
            from .checkout_check import store_locale
            context_options["timezone_id"], context_options["locale"] = store_locale(driver.store_host)
        ctx = await browser.new_context(
            user_agent=profile.user_agent_for(browser.version),
            viewport=profile.viewport,
            extra_http_headers=profile.extra_headers,
            is_mobile=profile.is_mobile,
            has_touch=profile.has_touch,
            service_workers="block",  # SW fetches would run outside the guarded page
            **context_options,
        )
        guard: Optional[EgressGuard] = None
        gate: Optional[CheckoutGate] = None
        prepare_only = False
        behavior = BehaviorRecorder()
        rules = getattr(self, "yara_rules", None)
        # Script bodies are kept in every mode (bounded, yara_scan.py): YARA matches them, and the
        # scorer reads the injection evidence (body_markers) and the CDN-blocked scripts.
        scripts: Optional[ScriptCollector] = ScriptCollector()
        documents: List[tuple] = []  # (source, url, html) for YARA: the landing page and its frames
        # The landing's rendered DOM and its frame documents, for YARA and the kept page source.
        content, content_url = "", ""
        frame_docs: List[Tuple[str, str]] = []  # (url, html)
        # kept in every mode (bounded, eval_capture.py); a URL probe has no served HTML to cut inline
        # blocks from, so it reads the document's own inline scripts through the debugger instead
        evals = EvalCapture(read_inline=not site)
        cards: Optional[CardWatcher] = CardWatcher() if site else None  # card inputs inserted, and by whom
        cards_present = 0
        cards_charset: Optional[str] = None  # how the browser decoded the document (card_watch.summarize)
        # Who reads the typed card number (checkout run only). After behavior's: both wrap
        # addEventListener, and ours must be the outer wrapper (card_read.py).
        reads: Optional[CardReadWatcher] = CardReadWatcher() if driver is not None else None

        scanner_marks: Dict[str, List[str]] = {}  # kept body hash -> what the scanner found on it
        yara_matches: List[dict] = []

        def load_captures() -> LoadCaptures:
            """The full body of every script this load kept, and what it saw but did not keep
            (script_capture.py), from whatever the load holds when called: it works from a
            ``finally`` too, after a failure or a cancel part-way. The document is the served HTML
            in a survey and the rendered DOM in a probe, the same bytes the page source keeps."""
            page_url = str(served_resp.url) if served_resp is not None else final_url
            document = None
            if site:
                if served is not None:
                    document = _document_capture(page_url, served, served_length)
            elif content:
                document = _document_capture(content_url or page_url, content.encode("utf-8", "replace"))
            captures = build_load_captures(page_url, collector=scripts, evals=evals,
                                           served_html=served if site else None, document=document)
            for script in captures.scripts:
                script.scanner_marks = list(scanner_marks.get(script.sha256, ()))
            return captures

        if captures_ref is not None:
            captures_ref.append(load_captures)  # _scan_in_context reads it after a failure

        try:
            await behavior.attach(ctx)  # before new_page: hooks must precede every page script
            if cards is not None:
                # also before the eval-capture seal: its init script is then known by content
                await cards.attach(ctx)
            if reads is not None:
                await reads.attach(ctx)
            if driver is not None:
                # Product, cart and checkout URL through ctx.request, before any page or gate exists.
                if not await driver.prepare(ctx):
                    prepare_only = True
                    return result  # the finally closes the context; nothing was navigated
                gate = CheckoutGate(browser, ctx, self.host_allowed, proxy=self.session_proxies.get(browser),
                                    card=driver.card)
                await gate.prepare()  # browser-wide Fetch, before the context has a page
            page = await ctx.new_page()
            behavior.watch(page)
            if gate is not None:
                cdp = await gate.start(page)  # on about:blank, before goto: replaces EgressGuard
            else:
                guard = EgressGuard(await ctx.new_cdp_session(page), self.host_allowed)
                await guard.start()  # before goto: the first navigation is checked too
                cdp = guard.cdp
            # The UA string alone is not enough: client hints would still say HeadlessChrome.
            try:
                override = {
                    "userAgent": profile.user_agent_for(browser.version),
                    "userAgentMetadata": profile.user_agent_metadata(browser.version),
                }
                if profile.nav_platform:
                    override["platform"] = profile.nav_platform
                if "locale" in context_options:  # the override would otherwise reset Accept-Language
                    override["acceptLanguage"] = context_options["locale"]
                await cdp.send("Emulation.setUserAgentOverride", override)
            except PlaywrightError as e:
                print(f"[engine] client-hint override failed: {str(e)[:200]}")

            tasks: Set[asyncio.Task] = set()  # strong refs; asyncio only keeps weak ones
            # "load" until the landing is analysed, then "click" for the click probe. What
            # happens after the click is recorded as evidence but never moves final_url.
            phase = "load"
            popups_seen = 0

            def note_redirect() -> None:
                """Count one redirect (3xx or client-side); past max_hops, flag a loop and stop the page."""
                nonlocal redirect_count
                redirect_count += 1
                if redirect_count >= self.max_hops:
                    result.metadata["redirect_loop"] = True
                    task = asyncio.ensure_future(page.close())
                    tasks.add(task)
                    task.add_done_callback(tasks.discard)
                    task.add_done_callback(lambda t: t.cancelled() or t.exception())  # page already gone

            async def on_resp(r: Response):
                nonlocal final_url, content_type, main_status, served_resp
                try:  # [P4] Sanitize header extraction from bad response
                    if phase == "click":
                        # Responses to our own click probe: a click-hijack's 3xx hops (its
                        # click_hijack hop is the record) and its landing page must not
                        # replace the content_type that page_signals was built from.
                        return
                    if r.request.is_navigation_request() and r.request.frame == page.main_frame:
                        main_status = r.status  # every mode: a refused landing is not a page read
                        if site and not (300 <= r.status < 400):
                            served_resp = r
                    if r.status < 300:
                        # Last main-frame navigation response wins: it is the landing document.
                        if r.request.is_navigation_request() and r.request.frame == page.main_frame:
                            raw = r.headers.get("content-type") or ""
                            content_type = raw.split(";")[0].strip().lower()
                        return
                    if not (300 <= r.status < 400):
                        return
                    # Only the page's own navigation is the chain. Subresources
                    # (pixels, CDN assets, XHR) and iframes redirect all the time.
                    if not (r.request.is_navigation_request() and r.request.frame == page.main_frame):
                        return
                    note_redirect()
                    # Resolve relative Location headers (e.g. "/next") against the
                    # current URL so final_url is always absolute.
                    location = r.headers.get("location")
                    if location:
                        final_url = str(urljoin(str(r.url), location))
                    intercepted.append(RedirectHop(
                        url=str(r.url),
                        status_code=r.status,
                        headers={k: v for k, v in r.headers.items() if isinstance(v, str)},
                        mechanism="http_3xx",
                    ))
                except Exception:
                    pass  # Ignore malformed headers (e.g., binary payloads)

            # Client-side navigations (JS, meta refresh, ...) leave the page before any
            # regex sees them, so watch them through CDP. frameRequestedNavigation does not
            # fire for the initial goto or for HTTP 3xx, so these never double-count with
            # on_resp. The hop's url is the page that issued the navigation (the last
            # committed main-frame URL), the destination goes in evidence["to"].
            await cdp.send("Page.enable")
            tree = await cdp.send("Page.getFrameTree")
            main_frame_id = tree["frameTree"]["frame"]["id"]
            # who started each script request; the scorer and site report read it. Frames of the
            # harness's own scripts (our hooks wrap appendChild and friends) are passed over.
            tracer = ScriptTracer(evals.harness_script_ids)
            await tracer.attach(cdp, main_frame_id)
            # Code the page builds at runtime (eval, new Function), before goto. The warm-up makes Playwright
            # parse its own main-world scripts now, so they are known and not mistaken for the page's.
            # Every main-world evaluate the engine makes later is run once here, so its payload is known by content.
            async def warm_up() -> None:
                for expression in ("'mandacaru' + '-warm-up'", NEUTRAL_POINT_JS):
                    try:
                        await page.evaluate(expression)
                    except BROWSER_ERRORS:
                        pass
                try:
                    await behavior.warm_up(page)  # a binding round trip: Playwright's delivery script
                except BROWSER_ERRORS:
                    pass
                if reads is not None:
                    try:
                        await reads.warm_up(page)  # the card-read hooks' binding round trip too
                    except BROWSER_ERRORS:
                        pass
            await evals.attach(cdp, warm_up=warm_up)
            # The checkout run loads the checkout URL its driver found (on the store's site).
            nav_url = driver.checkout_url if driver is not None and driver.checkout_url else target_url
            if nav_url != target_url:
                final_url = nav_url
            current_url = nav_url

            def on_frame_navigated(event: dict) -> None:
                nonlocal current_url
                frame = event.get("frame") or {}
                if frame.get("id") == main_frame_id and frame.get("url"):
                    current_url = frame["url"]

            def on_requested_navigation(event: dict) -> None:
                nonlocal final_url
                if event.get("frameId") != main_frame_id:
                    return
                if redirect_count >= self.max_hops:
                    return  # loop already flagged; events queued behind the close are noise
                reason = event.get("reason") or "other"
                destination = (event.get("url") or "")[:MAX_EVIDENCE_URL]
                if phase == "click":
                    # Our click hit no link, yet the page left: a script hijacked the click.
                    intercepted.append(RedirectHop(
                        url=current_url,
                        mechanism="click_hijack",
                        evidence=json.dumps({
                            "id": "click_hijack", "reason": reason, "trigger": "click", "to": destination,
                        }),
                    ))
                    return
                mechanism = NAVIGATION_MECHANISMS.get(reason, "client_navigation")
                # A page reloading itself (location.href = location.href, a refresh timer
                # without url=) goes nowhere: record it, but not as a redirect. It still
                # counts toward max_hops so a reload loop stops.
                self_nav = (mechanism in REDIRECT_MECHANISMS and bool(destination)
                            and urldefrag(destination)[0] == urldefrag(current_url)[0])
                if self_nav:
                    mechanism = "client_navigation"
                    note_redirect()
                elif mechanism in REDIRECT_MECHANISMS:
                    note_redirect()
                    if destination:
                        final_url = destination
                evidence = {
                    "id": mechanism,
                    "reason": reason,
                    "disposition": event.get("disposition"),
                    "to": destination,
                }
                if self_nav:
                    evidence["self"] = True
                intercepted.append(RedirectHop(
                    url=current_url,
                    mechanism=mechanism,
                    evidence=json.dumps(evidence),
                ))

            def on_window_open(event: dict) -> None:
                # window.open, target=_blank, ... Blocked by --block-new-web-contents, so
                # nothing loads; the attempt itself is the evidence. Not a redirect: the
                # visitor's own tab stays where it is.
                nonlocal popups_seen
                popups_seen += 1
                if popups_seen > MAX_POPUP_HOPS:
                    result.metadata["popups_dropped"] = popups_seen - MAX_POPUP_HOPS
                    return
                intercepted.append(RedirectHop(
                    url=current_url,
                    mechanism="popup_open",
                    evidence=json.dumps({
                        "id": "popup_open",
                        "to": (event.get("url") or "")[:MAX_EVIDENCE_URL],
                        "trigger": phase,
                        "user_gesture": bool(event.get("userGesture")),
                    }),
                ))

            cdp.on("Page.frameNavigated", on_frame_navigated)
            cdp.on("Page.frameRequestedNavigation", on_requested_navigation)
            cdp.on("Page.windowOpen", on_window_open)

            page.on("response", on_resp)
            if scripts:
                scripts.watch(page)

            # 1. Navigate. `load` (not networkidle): one slow subresource must not sink the scan.
            try:
                await page.goto(nav_url, wait_until="load", timeout=self.timeout_ms)
            except BROWSER_ERRORS as e:
                # [P4] Sanitize error string for Metadata Injection Protection
                result.metadata["raw_error"] = str(e).replace("\x00", "").strip()[:256]

            # 2. Bounded settle so late client-side redirects and lazy content can show up.
            if not page.is_closed():
                try:
                    await page.wait_for_load_state("networkidle", timeout=SETTLE_MS)
                except (PlaywrightTimeoutError, asyncio.TimeoutError):
                    result.metadata["settle_timed_out"] = True
                except PlaywrightError as e:
                    print(f"[engine] settle failed: {str(e)[:200]}")
            # Card inputs on the settled page, counted in Playwright's utility world (not the page's).
            if cards is not None and not page.is_closed():
                try:
                    cards_present = await asyncio.wait_for(
                        page.locator("css=" + CARD_SELECTOR).count(), CARD_COUNT_TIMEOUT_S)
                except BROWSER_ERRORS as e:
                    print(f"[engine] card input count failed: {str(e)[:200]}")
                try:
                    cards_charset = await asyncio.wait_for(
                        _document_charset(cdp, main_frame_id), CARD_COUNT_TIMEOUT_S)
                except BROWSER_ERRORS as e:
                    print(f"[engine] document charset unavailable: {str(e)[:200]}")

            # The checkout run's own steps, on the settled page and before the analysis half.
            if driver is not None and gate is not None and not page.is_closed():
                driver.landing_status = main_status
                driver.tracer = tracer  # its record count marks the scripts loaded after a method was chosen
                try:
                    await driver.exercise(page, cdp, gate, main_frame_id)
                except BROWSER_ERRORS as e:
                    print(f"[engine] checkout run failed: {str(e)[:200]}")

            # 3. Analysis half. Each step stands alone; a closed page (redirect loop) skips them.
            # Only a real http(s) page counts: a refused/failed/download navigation leaves
            # about:blank or chrome-error://, and the tracked URL is the better answer then.
            if not page.is_closed() and page.url.startswith(("http://", "https://")):
                final_url = page.url
            # A failed navigation leaves Chrome's own error page, and a non-HTML landing document
            # (audio, PDF, ...) is wrapped in Chrome's markup: neither is the site's HTML.
            error_page = (not page.is_closed()) and page.url.startswith("chrome-error://")
            if error_page:
                result.metadata["navigation_failed"] = final_url
            is_html = not content_type or content_type.startswith(HTML_CONTENT_TYPES)
            if not page.is_closed() and not error_page and is_html:
                try:
                    content_url = page.url
                    content = await page.content()
                except BROWSER_ERRORS as e:
                    print(f"[engine] page.content() failed: {str(e)[:200]}")
            # Whether the site's own HTML was read at all: false for Chrome's error page, a
            # non-HTML landing, about:blank or a failed page.content(). A low score then says
            # nothing about the page, so the client verdict reads it as unknown.
            result.metadata["page_read"] = bool(content) and content_url.startswith(("http://", "https://"))
            if served_resp is not None:
                served, served_length = await _served_body(served_resp)
            if site and content:
                links = extract_links(content, final_url, limit=2000)
            signals = extract_page_signals(content) if content else {"title": "", "password_inputs": 0, "forms": 0}
            signals["content_type"] = content_type
            signals["error_page"] = error_page
            # A firewall's refusal or a CDN's bot check is their page, not the site's: the site
            # wasn't read, so a low score must not reach a client as "safe" (or be reused).
            if result.metadata["page_read"] and (
                    refused_status(main_status) or looks_like_challenge(main_status, signals["title"], content)):
                result.metadata["page_read"] = False
            result.metadata["page_signals"] = signals
            # Ad slots are iframes, often cross-origin: their documents are where injected code
            # tends to be. Bounded count; a frame that's gone is skipped. Read in every mode: a
            # flagged load keeps them as page source even when no YARA rules are loaded.
            for frame in (page.frames[1:MAX_FRAMES + 1] if not page.is_closed() else []):
                try:
                    frame_docs.append((frame.url, await frame.content()))
                except BROWSER_ERRORS:
                    pass
            if rules:
                if content:
                    documents.append(("page", content_url, content))
                documents += [("frame", url, html) for url, html in frame_docs]
            if content:
                # No try/except here on purpose: a bug (or SoftTimeLimitExceeded) must fail the job.
                findings = self.analyst.analyze_content(content)
                for finding in findings:
                    # One hop per signature with its real mechanism. Regex hits are
                    # "code present" signals; redirects that fire come from CDP above.
                    intercepted.append(RedirectHop(
                        url=page.url,
                        mechanism=SIGNATURE_MECHANISMS.get(finding["id"], "static_analysis"),
                        evidence=json.dumps(finding),  # [P4] JSON-serializable evidence
                    ))
            if not page.is_closed():
                shot_path = os.path.join(
                    shot_dir, f"landing_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png")
                try:
                    await page.screenshot(path=shot_path, full_page=full_page, timeout=SCREENSHOT_TIMEOUT_MS)
                except (PlaywrightTimeoutError, asyncio.TimeoutError) as e:
                    # Playwright waits for document.fonts.ready, which never resolves while the
                    # document is still loading (the slow-subresource case). Take a plain viewport
                    # capture straight from CDP instead of leaving the scan without a screenshot.
                    print(f"[engine] screenshot timed out ({str(e)[:80]!r}), falling back to CDP capture")
                    try:
                        shot = await asyncio.wait_for(
                            cdp.send("Page.captureScreenshot", {"format": "png"}), SCREENSHOT_TIMEOUT_MS / 1000)
                        with open(shot_path, "wb") as fh:
                            fh.write(base64.b64decode(shot["data"]))
                    except BROWSER_ERRORS as e2:
                        print(f"[engine] CDP screenshot failed: {str(e2)[:200]}")
                except PlaywrightError as e:
                    print(f"[engine] screenshot failed: {str(e)[:200]}")

            # 4. Click probe, after everything above has captured the landing as loaded. Not on
            # the checkout run, whose clicks are its driver's.
            if driver is None and not page.is_closed():
                point = None
                try:
                    raw = await page.evaluate(NEUTRAL_POINT_JS)
                    # The page computed this: accept only [x, y, W, H] numbers with the
                    # point inside a sane layout viewport.
                    if (isinstance(raw, list) and len(raw) == 4
                            and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in raw)
                            and 0 < raw[2] <= 20000 and 0 < raw[3] <= 20000
                            and 0 <= raw[0] < raw[2] and 0 <= raw[1] < raw[3]):
                        point = (float(raw[0]), float(raw[1]))
                except BROWSER_ERRORS as e:
                    print(f"[engine] click probe: no point ({str(e)[:200]})")
                if point is None:
                    result.metadata["click_probe"] = "skipped"
                else:
                    phase = "click"  # before the click: its events can arrive before click() returns
                    behavior.trigger = "click"  # behaviors from here on followed our click
                    try:
                        await asyncio.wait_for(page.mouse.click(*point), CLICK_SETTLE_MS / 1000 * 3)
                        result.metadata["click_probe"] = "clicked"
                        await asyncio.sleep(CLICK_SETTLE_MS / 1000)
                    except BROWSER_ERRORS as e:
                        result.metadata["click_probe"] = "failed"
                        print(f"[engine] click probe failed: {str(e)[:200]}")
            if scripts:
                await scripts.drain()  # bodies can only be read while the context is open
            await evals.drain()
        finally:
            try:
                try:
                    await ctx.close()  # the page and context first: an armed gate guards them until then
                except BROWSER_ERRORS:
                    pass  # browser already gone
            finally:
                if gate is not None:
                    await gate.close()  # then browser-wide Fetch off, so other contexts run unpaused
            blocked_by = guard or gate
            if blocked_by is not None and blocked_by.blocked_hosts:
                result.metadata["guard_blocked_hosts"] = list(blocked_by.blocked_hosts)
            if driver is not None:
                result.metadata["checkout"] = driver.record
                if prepare_only:
                    result.metadata["checkout_prepare_only"] = True
                    result.final_url = target_url
                    result.end_time = datetime.now()

        if driver is not None and gate is not None:
            # The gate's requests, reduced to where the test card number went; bodies never leave here.
            hits, more = card_hits(gate.requests, driver.card, driver.store_host)
            result.metadata["checkout_requests"] = {
                "hits": hits, "hits_more": more, "requests": len(gate.requests), "dropped": gate.dropped,
                "blocked_after_arm": len(gate.failed_after_arm), "bodies_unread": gate.bodies_unread,
            }
            if driver.record.get("guard") is not None:  # the count at the context's end, as above
                driver.record["guard"]["blocked_after_arm"] = len(gate.failed_after_arm)
            # Data sent to other sites (POSTs, beacons, WebSocket frames): where, how much, and whether
            # it held the test email. A skimmer that sent the details but not a matchable number shows here.
            from .checkout_check import EMAIL
            driver.record["outbound"], driver.record["outbound_more"] = outbound_summary(
                gate.requests, driver.store_host, EMAIL)

        served_url = str(served_resp.url) if served_resp is not None else final_url
        if driver is not None and gate is not None and reads is not None:
            # Who read the typed card number, judged against the checkout page as served.
            card_reads = summarize_reads(reads.events, driver.store_host, served_url, served,
                                         evals.positions_at(served_url), cards_charset, dropped=reads.dropped)
            result.metadata["card_reads"] = card_reads
            if card_reads["dropped"] > 0:
                driver.record["card_reads_incomplete"] = True  # some reads weren't kept: not fully checked
            # The checkout's scripts with their body hashes: the bodies exist only here, never in the result.
            entries, left_out = script_list(tracer.records if tracer else [], scripts.scripts if scripts else [],
                                            driver.store_host, served_url, driver.method_from)
            result.metadata["checkout_scripts"] = entries
            result.metadata["checkout_scripts_more"] = left_out
        if scripts and scripts.flagged:
            # Scripts the CDN refused as malware on the visitor's behalf (no body to scan).
            result.metadata["flagged_scripts"] = list(scripts.flagged)
        # Cross-site scripts started by script, with the obfuscation of the loader and of what it
        # loaded. The URL probe has no served HTML, so its inline injections carry no block.
        result.metadata["injections"] = find_injections(tracer.records if tracer else [], served_url, served,
                                                        dict(scripts.scripts) if scripts else {})
        if site:
            served_text = served.decode("utf-8", "replace") if served is not None else content
            result.metadata.update({
                "main_status": main_status,
                "served_bytes": len(served) if served is not None else 0,
                "links": links,
                "script_requests": list(tracer.records) if tracer else [],
                "challenge": looks_like_challenge(main_status, signals["title"], served_text),
                # The served text and the rendered DOM: a store's scripts add some markers (the
                # ``woocommerce-js`` body class) only after load.
                "woocommerce": looks_like_woocommerce(served_text) or looks_like_woocommerce(content),
                # What the served HTML says (not the rendered DOM, which the page's own scripts
                # can rewrite): the checkout run is skipped below 10.8.0 or without a version.
                "woocommerce_version": served_woocommerce_version(served),
            })
            if result.metadata["challenge"]:
                result.metadata["challenge_vendor"] = challenge_vendor(signals["title"], served_text)
            if served is not None and result.metadata.get("page_read") and not result.metadata["challenge"]:
                result.metadata["wordpress_html_components"] = wordpress_html_components(served_text, served_url)
            if cards is not None:
                # The landing document's own host is the site here: a load does not know the site
                # survey's site host (the homepage loads run before it is resolved).
                result.metadata["card_inputs"] = summarize_card_inputs(
                    cards.events, cards_present, urlsplit(served_url).hostname or "", served_url, served,
                    dropped=cards.dropped, parsed=evals.positions_at(served_url), charset=cards_charset)

        eval_stages = [_eval_stage_entry(stage) for stage in evals.stages]
        result.metadata["eval_stages"] = eval_stages
        if evals.dropped:
            result.metadata["eval_stages_dropped"] = evals.dropped
        if evals.repeated:
            result.metadata["eval_stages_repeated"] = evals.repeated

        if rules:
            buffers = [("served", served_url, served)] if site and served is not None else []
            buffers += [(src, url, html.encode("utf-8", "replace")) for src, url, html in documents]
            # Runtime-built code goes before the script bodies: when the scan budget runs out, those are cut first.
            # (a stage too long to have been read has no source and no buffer)
            eval_index = {}  # eval_stages position -> buffer index
            for i, stage in enumerate(evals.stages):
                if not stage.oversized:
                    eval_index[i] = len(buffers)
                    buffers.append(("eval", stage.caller_url or served_url, stage.source))
            buffers += [("script", url, body) for url, body in scripts.scripts]
            # Matched per buffer in both modes, so every kept body learns its rules (scanner_marks);
            # the URL probe still reports one finding per rule, the first in buffer order.
            yara_matches, stats = await scan_buffers(rules, buffers, per_buffer=True)
            for match in yara_matches:
                if match.get("source") not in _kept_sources(site):
                    match.pop("sha256", None)  # a frame, or a survey's rendered DOM: no body was kept
            stats["scripts_dropped"] = scripts.dropped
            result.metadata["yara"] = stats
            for match in (yara_matches if site else collapse_per_rule(yara_matches)):
                intercepted.append(RedirectHop(url=match["url"], mechanism=YARA_MECHANISM, evidence=json.dumps(match)))
            if site:
                hit = {m.get("buffer_index") for m in yara_matches}
                for i, entry in enumerate(eval_stages):
                    entry["yara_matched"] = eval_index.get(i) in hit
        scanner_marks.update(_scanner_marks(yara_matches, eval_stages, result.metadata["injections"]))

        # The page source beside the screenshot; scan() and the site survey prune it unless the
        # load turns out to be a threat (page_source.py).
        source = await asyncio.to_thread(
            write_page_source, task_folder, shot_dir,
            (served_url, served) if site and served is not None else None,
            (content_url, content) if content else None, frame_docs)
        if source is not None:
            result.metadata["page_source"] = source
        # Script bodies on a private attribute: never in metadata, model_dump() or the stored result.
        result._script_captures = await asyncio.to_thread(load_captures)

        # What the page tried to do to the visitor, after the context is gone (no late events).
        result.hops = intercepted + behavior.hops()
        result.final_url = final_url
        result.end_time = datetime.now()
        # A "chain" means at least one actual redirect mechanism was observed;
        # passive static findings (e.g. a base64 blob) don't count on their own.
        result.is_redirect_chain_detected = any(
            h.mechanism in REDIRECT_MECHANISMS for h in intercepted
        )
        return result
