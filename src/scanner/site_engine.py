"""The site quick check, end to end (spec §4): the homepage in four profiles, page picking,
budgeted stage-2 loads, site-mode scoring and the report.

One browser and one egress proxy serve every load; each load gets a fresh context. The site
budget runs from the start of stage 1: once it is spent no load starts, loads still running
get ``grace_s`` more and are then cancelled, and every load that didn't run is recorded as
not checked for lack of time.
"""
from __future__ import annotations

import asyncio
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from .card_match import TEST_CARDS
from .checkout_check import CheckoutDriver
from .engine import BROWSER_ERRORS, LoadOptions, MandacaruEngine
from .models import ScanResult
from .page_picker import pick_pages, probe_url
from .page_source import prune_page_sources, sources_in
from .site_findings import CHECKOUT_PROFILE, Load, usable_load
from .site_identity import host_of, on_site, resolve_site_host
from .site_report import build_report, classify_load
from .woo import checkout_url, version_allows_checkout
from .wordpress_html import merge_components

HOMEPAGE_PROFILES = ("default", "mobile-ios", "googlebot", "search-clicker")
PAGE_PROFILES = ("default", "mobile-ios", "googlebot")
# A WooCommerce checkout that wasn't picked is loaded as one visitor only.
CHECKOUT_PROFILES = ("default",)

NOTE_HTTP = "Checked over http"
NOTE_OFFSITE = "No pages could be picked because the homepage left the site"

# The checkout test run's own deadline, inside the site budget (global constraints).
CHECKOUT_RUN_S = 90.0

MAX_ERROR_CHARS = 256
# After cancelling the loads still running at the deadline, how long to wait for their
# contexts to close before the browser is closed under them.
CANCEL_WAIT_S = 5.0

_Job = Tuple[int, str, str]  # (page index, url, profile)
_Outcome = Tuple[Optional[ScanResult], Optional[str], Optional[str]]  # (result, error, screenshot)


@dataclass
class SiteOutcome:
    report: dict
    homepage_url: str
    final_url: str
    worst_score: float
    redirect_chain: bool
    artifact_manifest: dict
    raw_error: Optional[str]
    wordpress_components: list = field(default_factory=list)


_host = host_of  # the URL's lower-case hostname without a trailing dot; '' when there is none


def _netloc(host: str, port: Optional[int]) -> str:
    host = "[{}]".format(host) if ":" in host else host
    return host if port is None else "{}:{}".format(host, port)


def _root(base_url: str, fallback_url: str, site_host: str) -> str:
    """``<scheme>://<site_host>[:port]/``, with the scheme and port of ``base_url`` (a landing,
    page-supplied), or of ``fallback_url`` when ``base_url``'s port doesn't parse."""
    try:
        parts = urlsplit(base_url)
        port = parts.port
    except ValueError:
        parts = urlsplit(fallback_url)
        port = parts.port
    return urlunsplit((parts.scheme, _netloc(site_host, port), "/", "", ""))


def _page_key(url: str):
    """What makes two page URLs the same page: scheme, host, port and path, ignoring a trailing
    slash, the query and the fragment. None for a URL that doesn't parse."""
    try:
        parts = urlsplit(url)
        return (parts.scheme.lower(), (parts.hostname or "").lower(), parts.port, parts.path.rstrip("/"))
    except ValueError:
        return None


def _error(e: BaseException) -> str:
    return str(e).replace("\x00", "").strip()[:MAX_ERROR_CHARS]


def _shot(task_folder: str, shot_dir: str, since: float) -> Optional[str]:
    """The newest landing screenshot written into shot_dir since ``since``, relative to the task folder."""
    folder = os.path.join(task_folder, shot_dir)
    try:
        names = os.listdir(folder)
    except OSError:
        return None
    best = None  # type: Optional[Tuple[float, str]]
    for name in names:
        if not (name.startswith("landing_") and name.endswith(".png")):
            continue
        try:
            mtime = os.stat(os.path.join(folder, name)).st_mtime
        except OSError:
            continue
        if mtime >= since and (best is None or (mtime, name) > best):
            best = (mtime, name)
    return os.path.join(shot_dir, best[1]) if best else None


def _source(result: Optional[ScanResult]) -> Optional[str]:
    """The page source folder a load wrote (engine: ``metadata["page_source"]``), if any."""
    source = result.metadata.get("page_source") if result is not None else None
    return source if isinstance(source, str) else None


def _raise_bugs(tasks) -> None:
    """Re-raise what a finished load raised: browser errors are caught in the load itself,
    so anything here is a bug or Celery's SoftTimeLimitExceeded."""
    for task in tasks:
        if task.done() and not task.cancelled() and task.exception() is not None:
            raise task.exception()


class SiteScanner:
    def __init__(self, engine: MandacaruEngine, budget_s: float = 150.0, concurrency: int = 6,
                 grace_s: float = 10.0, page_limit: int = 5):
        self.engine = engine
        self.budget_s = budget_s
        self.concurrency = concurrency
        self.grace_s = grace_s
        self.page_limit = page_limit

    @staticmethod
    def _checkout_gate(default: Optional[ScanResult], default_state: str,
                       site_host: str) -> Tuple[dict, Optional[str]]:
        """Whether the checkout run may start, from the default homepage load: ``(state, root)``.
        ``state`` is the report's account before the run (``checkout_section``); ``root`` is the
        store's post-redirect root (the landing's scheme, host and port, path ``/``), None when
        the run must not start. A default load that wasn't checked says nothing about the store:
        the run doesn't start and the report says it didn't finish."""
        if default is None or default_state == "not_checked":
            return {"state": "not_finished", "why": None, "version": None}, None
        version = default.metadata.get("woocommerce_version")
        version = version if isinstance(version, dict) else None
        landing = default.final_url or ""
        if default.metadata.get("woocommerce") is not True or not on_site(_host(landing), site_host):
            return {"state": "not_woocommerce", "why": None, "version": version}, None
        allowed, why = version_allows_checkout(version)
        if not allowed:
            return {"state": "skipped", "why": why, "version": version}, None
        # The landing's scheme, host and port only: never its userinfo (page-supplied). Its own host
        # is kept (the www twin too), so the add-to-cart GET isn't redirected between apex and www.
        parts = urlsplit(landing)
        try:
            port = parts.port
        except ValueError:
            return {"state": "not_finished", "why": None, "version": version}, None
        root = urlunsplit((parts.scheme, _netloc(_host(landing), port), "/", "", ""))
        return {"state": None, "why": None, "version": version}, root

    async def _load(self, browser, task_folder: str, job: _Job, sem: asyncio.Semaphore,
                    deadline: float) -> _Outcome:
        index, url, profile = job
        async with sem:
            if time.monotonic() >= deadline:
                return None, "budget", None
            shot_dir = os.path.join("pages", str(index), profile)
            options = LoadOptions(site=True, shot_dir=shot_dir, full_page=(index == 0 and profile == "default"))
            since = time.time()
            try:
                result = await self.engine._scan_in_context(browser, url, profile, task_folder,
                                                            primary=False, options=options)
            except BROWSER_ERRORS as e:
                return None, _error(e) or "load_failed", _shot(task_folder, shot_dir, since)
            return result, None, _shot(task_folder, shot_dir, since)

    async def _checkout_run(self, task_folder: str, index: int, root: str, site_host: str, card: str,
                            guess: Optional[str], sem: asyncio.Semaphore, deadline: float,
                            blocked: List[str]) -> Tuple[_Outcome, Optional[CheckoutDriver]]:
        """The checkout test run: one job holding one semaphore slot, in a browser session of its
        own (its own egress proxy and gate: an armed gate holds every context of its browser).
        The driver's deadline is taken once the slot is held: at most CHECKOUT_RUN_S, never past
        the site's. The session closes after the load (page and context, then the gate, inside
        the load; then the browser and its proxy), also when the site budget cancels the job."""
        async with sem:
            if time.monotonic() >= deadline:
                return (None, "budget", None), None
            driver = CheckoutDriver(root, site_host, card, min(deadline, time.monotonic() + CHECKOUT_RUN_S),
                                    checkout_url=guess)
            shot_dir = os.path.join("pages", str(index), CHECKOUT_PROFILE)
            options = LoadOptions(site=True, shot_dir=shot_dir, full_page=False, checkout=driver)
            since = time.time()
            try:
                async with self.engine.browser_session(checkout=True) as (browser, proxy):
                    try:
                        result = await self.engine._scan_in_context(browser, root, "default", task_folder,
                                                                    primary=False, options=options)
                    finally:
                        blocked.extend(proxy.blocked_hosts)
            except BROWSER_ERRORS as e:
                return (None, _error(e) or "load_failed", _shot(task_folder, shot_dir, since)), driver
            return (result, None, _shot(task_folder, shot_dir, since)), driver

    async def _run(self, browser, task_folder: str, jobs: List[_Job], sem: asyncio.Semaphore,
                   deadline: float, first: Optional[Awaitable] = None) -> List[Any]:
        """Run the jobs under the semaphore until the deadline, then the grace period, then cancel.
        ``first`` (the checkout run) is started before the jobs, so it is first in line for a
        slot; its outcome is the first one returned, ``((None, "budget", None), None)`` when cut."""
        if not jobs and first is None:
            return []
        tasks = [asyncio.ensure_future(first)] if first is not None else []
        tasks += [asyncio.ensure_future(self._load(browser, task_folder, job, sem, deadline)) for job in jobs]
        cut = set()  # type: set
        try:
            _, pending = await asyncio.wait(tasks, timeout=max(0.0, deadline - time.monotonic()),
                                            return_when=asyncio.FIRST_EXCEPTION)
            _raise_bugs(tasks)
            if pending:
                _, pending = await asyncio.wait(pending, timeout=self.grace_s, return_when=asyncio.FIRST_EXCEPTION)
                _raise_bugs(tasks)
            cut = set(pending)
            for task in cut:
                task.cancel()
            if cut:
                # Let each cancelled load close its context before the browser goes away.
                await asyncio.wait(cut, timeout=CANCEL_WAIT_S)
                _raise_bugs(cut)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
        cut_outcome = (None, "budget", None)  # type: _Outcome
        out = [cut_outcome if task in cut or task.cancelled() else task.result() for task in tasks]
        if first is not None and out[0] is cut_outcome:
            out[0] = (cut_outcome, None)
        return out

    async def scan(self, homepage_url: str, checkout: bool = False, checkout_card: str = TEST_CARDS[0]) -> SiteOutcome:
        """Survey the site from ``homepage_url``. ``checkout`` (opt-in, off by default) adds the
        checkout test run (checkout_check.py) on a WooCommerce store whose version allows it; it
        is the only way a survey touches a cart. ``checkout_card`` is the published test number.

        Only the loads the report's findings name keep their page source (page_source.py); a
        survey that fails keeps none."""
        task_folder = self.engine.artifacts.create_task_folder(self.engine.task_id)
        try:
            return await self._scan(homepage_url, checkout, checkout_card)
        except BaseException:
            await asyncio.to_thread(prune_page_sources, task_folder, set())
            raise

    async def _scan(self, homepage_url: str, checkout: bool, checkout_card: str) -> SiteOutcome:
        engine = self.engine
        task_folder = engine.artifacts.create_task_folder(engine.task_id)
        deadline = time.monotonic() + self.budget_s
        sem = asyncio.Semaphore(self.concurrency)
        notes = []  # type: List[str]
        blocked = []  # type: List[str]

        async with engine.browser_session() as (browser, proxy):
            # Stage 1: the homepage in every homepage profile at once.
            home_jobs = [(0, homepage_url, p) for p in HOMEPAGE_PROFILES]
            home = await self._run(browser, task_folder, home_jobs, sem, deadline)
            default = home[0][0]
            if (default is not None and default.metadata.get("navigation_failed")
                    and "net::ERR_" in str(default.metadata.get("raw_error") or "")
                    and urlsplit(homepage_url).scheme == "https"):
                # A network-level failure over https: try http once, and keep only that set.
                # The discarded loads' screenshots go first (before the rerun can write a
                # same-named file), so the manifest lists only loads in the report.
                for _, _, shot in home:
                    if shot:
                        try:
                            os.remove(os.path.join(task_folder, shot))
                        except OSError:
                            pass
                homepage_url = urlunsplit(("http",) + tuple(urlsplit(homepage_url))[1:])
                home_jobs = [(0, homepage_url, p) for p in HOMEPAGE_PROFILES]
                home = await self._run(browser, task_folder, home_jobs, sem, deadline)
                default = home[0][0]
                notes.append(NOTE_HTTP)

            entered_host = _host(homepage_url)
            landing = default.final_url if default is not None else None
            landing_host = _host(landing)
            site_host, offsite_domain = resolve_site_host(
                entered_host, "http://{}/".format(_netloc(landing_host, None)) if landing_host else "")
            states = [classify_load(result, error, homepage=True) for result, error, _ in home]

            # Links come from the first homepage landing that stayed on the site.
            links = None  # type: Optional[List[str]]
            checked_any = False
            for (result, _, _), (state, _) in zip(home, states):
                if state == "not_checked" or result is None:
                    continue
                checked_any = True
                if on_site(_host(result.final_url), site_host):
                    links = [u for u in result.metadata.get("links") or [] if isinstance(u, str)]
                    break
            root = _root(landing if landing and _host(landing) == site_host else homepage_url,
                         homepage_url, site_host)
            picked = []  # type: List[str]
            if links is None:
                if checked_any:
                    notes.append(NOTE_OFFSITE)
            else:
                for url in pick_pages(links, site_host, root, limit=self.page_limit):
                    if await engine.host_allowed(_host(url)):
                        picked.append(url)

            # A WooCommerce store's checkout page is where a card skimmer lives: it is one of the
            # loads. Picked already, it keeps its three profiles; otherwise it is added after the
            # picked pages, before the probe, and loaded as the default visitor only.
            checkout_index = None  # type: Optional[int]
            extra_checkout = None  # type: Optional[str]
            if any(isinstance(result, ScanResult) and state != "not_checked"
                   and result.metadata.get("woocommerce") is True and on_site(_host(result.final_url), site_host)
                   for (result, _, _), (state, _) in zip(home, states)):
                checkout_page = checkout_url(links or [], site_host, root)
                key = _page_key(checkout_page)
                same = [i for i, url in enumerate(picked, start=1) if _page_key(url) == key]
                if same:
                    checkout_index = same[0]
                elif await engine.host_allowed(_host(checkout_page)):
                    extra_checkout = checkout_page
                    checkout_index = len(picked) + 1
            # The checkout test run (opt-in): only on a store whose default homepage load was checked,
            # stayed on the site and read as WooCommerce, at a version that allows it. Nothing
            # touches a cart unless every gate passes.
            run_state = None  # type: Optional[dict]
            run_root = None  # type: Optional[str]
            if checkout:
                run_state, run_root = self._checkout_gate(default, states[0][0], site_host)
            base = picked + ([extra_checkout] if extra_checkout else [])
            run_index = len(base) + 1 if run_root is not None else None
            probe_index = len(base) + 1 + (1 if run_index is not None else 0)

            # Stage 2: every picked page and the 404 probe in every page profile; an unpicked checkout
            # in one; the checkout run (its own browser) first in line for a slot.
            page_jobs = [(i, url, p) for i, url in enumerate(base, start=1)
                         for p in (CHECKOUT_PROFILES if i == checkout_index and extra_checkout else PAGE_PROFILES)]
            probe = probe_url(root, secrets.token_hex(6))
            page_jobs += [(probe_index, probe, p) for p in PAGE_PROFILES]
            guess = checkout_url(links or [], site_host, root) if run_index is not None else None
            first = (self._checkout_run(task_folder, run_index, run_root, site_host, checkout_card, guess, sem,
                                        deadline, blocked) if run_index is not None else None)
            pages = await self._run(browser, task_folder, page_jobs, sem, deadline, first=first)
            run_outcome, driver = pages.pop(0) if first is not None else (None, None)
            blocked += proxy.blocked_hosts

        jobs = home_jobs + page_jobs
        outcomes = home + pages
        loads = []  # type: List[Load]
        for (index, url, profile), (result, error, shot) in zip(jobs, outcomes):
            if result is not None:
                own_blocked = result.metadata.pop("guard_blocked_hosts", [])
                if own_blocked:
                    result.metadata["blocked_hosts"] = own_blocked
                    blocked += own_blocked
                engine.scorer.score(result, site_host=site_host)
            state, reason = classify_load(result, error, homepage=index == 0)
            loads.append(Load(page_index=index, page_url=url, profile=profile, state=state,
                              reason=reason, result=result, shot=shot, source=_source(result)))
        if run_outcome is not None:
            # The run's Load sits just before the probe; its page is the checkout URL it loaded.
            result, error, shot = run_outcome
            if result is not None:
                own_blocked = result.metadata.pop("guard_blocked_hosts", [])
                if own_blocked:
                    result.metadata["blocked_hosts"] = own_blocked
                    blocked += own_blocked
                engine.scorer.score(result, site_host=site_host)
            state, reason = classify_load(result, error)
            page = (driver.checkout_url if driver is not None and driver.checkout_url else None) or guess or run_root
            loads.append(Load(page_index=run_index, page_url=page, profile=CHECKOUT_PROFILE, state=state,
                              reason=reason, result=result, shot=shot, source=_source(result)))

        # Fold each page's other checked profiles into its default load (cloaking, worst score).
        by_page = {}  # type: Dict[int, List[Load]]
        for load in loads:
            if load.state != "not_checked" and load.result is not None:
                by_page.setdefault(load.page_index, []).append(load)
        worst = 0.0
        for page_loads in by_page.values():
            first = page_loads[0]
            if first.profile == "default":
                variants = {l.profile: l.result for l in page_loads[1:]}
                engine.scorer.combine(first.result, "default", variants)
            worst = max([worst] + [l.result.malicious_score for l in page_loads])

        rules = engine.yara_rules
        report = build_report(entered_host, site_host, offsite_domain, loads,
                              rules.count if rules else 0, blocked, notes, checkout_index=checkout_index,
                              checkout=run_state)
        # Page source stays only where a finding points researchers to it (and the manifest below
        # lists only what stayed).
        await asyncio.to_thread(prune_page_sources, task_folder, sources_in(report))
        default_error = home[0][1]
        if default is not None:
            raw_error = default.metadata.get("raw_error")
        else:
            raw_error = default_error if default_error != "budget" else None
        return SiteOutcome(
            report=report,
            homepage_url=homepage_url,
            final_url=landing or homepage_url,
            worst_score=worst,
            redirect_chain=any(l.result.is_redirect_chain_detected for l in loads if l.result is not None),
            artifact_manifest=engine.artifacts.get_task_manifest(engine.task_id),
            raw_error=raw_error,
            wordpress_components=merge_components([
                load.result.metadata.get('wordpress_html_components', []) for load in loads
                if usable_load(load) and on_site(_host(load.result.final_url), site_host)
            ]),
        )
