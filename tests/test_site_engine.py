"""The site quick-check orchestrator (SiteScanner) against a local server: homepage in four
profiles, page picking, budgeted stage-2 loads, scoring and the report."""
import pytest

from _support import _site_engine, requires_browser, requires_yara, site_server, yara_rules_dir  # noqa: F401


@requires_browser
@requires_yara
@pytest.mark.asyncio
async def test_site_scan_compromised_with_snippet_and_merged_footer(site_server, tmp_path, yara_rules_dir):
    from mandacaru.src.scanner.site_engine import SiteScanner

    out = await SiteScanner(_site_engine(tmp_path)).scan(f"{site_server}/")
    r = out.report
    assert r["verdict"]["verdict"] == "compromised"
    footer = [b for b in r["blocks"] if b["findings"][0]["details"]["rule"] == "js_skimmer_test_001" and b["location_kind"] == "page"]
    assert len(footer) == 1 and len(footer[0]["findings"][0]["pages"]) >= 3
    assert footer[0]["findings"][0]["snippet"]["line"] >= 1
    assert [p["index"] for p in r["checked"]["pages"]][-1] == len(r["checked"]["pages"]) - 1  # probe last
    assert any("/mandacaru-" in p["url"] for p in r["checked"]["pages"])
    # Homepage first, the probe last; the www-less loopback host is the site.
    pages = r["checked"]["pages"]
    assert pages[0]["url"] == f"{site_server}/" and "/mandacaru-" in pages[-1]["url"]
    assert [p["probe"] for p in pages] == [False] * (len(pages) - 1) + [True]
    assert [l["profile"] for l in pages[0]["loads"]] == ["default", "mobile-ios", "search-clicker", "googlebot"]
    assert all([l["profile"] for l in p["loads"]] == ["default", "mobile-ios", "googlebot"] for p in pages[1:])
    assert pages[0]["loads"][0]["landing"] == f"{site_server}/"
    assert pages[0]["loads"][0]["screenshot"].startswith("pages/0/default/landing_")
    assert out.worst_score == 1.0 and out.final_url == f"{site_server}/"
    assert any(a["rel_path"] == pages[0]["loads"][0]["screenshot"] for a in out.artifact_manifest["artifacts"])
    # The flagged loads keep their page source; every other load's is gone.
    from mandacaru.src.scanner.page_source import sources_in
    sources = footer[0]["findings"][0]["details"]["sources"]
    assert "pages/0/default/source" in sources
    assert (tmp_path / "site-job" / "pages" / "0" / "default" / "source" / "served.html.txt").is_file()
    kept = {str(p.relative_to(tmp_path / "site-job")) for p in (tmp_path / "site-job").rglob("source")}
    assert kept == sources_in(r)
    listed = {a["rel_path"].rsplit("/source/", 1)[0] + "/source" for a in out.artifact_manifest["artifacts"]
              if "/source/" in a["rel_path"]}
    assert listed == kept


@requires_browser
@requires_yara
@pytest.mark.asyncio
async def test_site_scan_googlebot_only_visitor(site_server, tmp_path, yara_rules_dir):
    from mandacaru.src.scanner.site_engine import SiteScanner

    out = await SiteScanner(_site_engine(tmp_path)).scan(f"{site_server}/g/")
    f = out.report["blocks"][0]["findings"][0]
    assert f["visitors"] == ["googlebot"]
    assert f["details"]["sources"] == ["pages/0/googlebot/source"]  # the visitor that saw it, no other


@requires_browser
@pytest.mark.asyncio
async def test_site_scan_obfuscated_injector_is_suspicious_plain_loader_is_clean(site_server, tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    assert (await SiteScanner(_site_engine(tmp_path)).scan(f"{site_server}/obf/")).report["verdict"]["verdict"] == "suspicious"
    assert (await SiteScanner(_site_engine(tmp_path)).scan(f"{site_server}/plain/")).report["verdict"]["verdict"] == "clean"


@requires_browser
@pytest.mark.asyncio
async def test_site_scan_phone_only_redirect_to_another_site_is_suspicious(site_server, tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    out = await SiteScanner(_site_engine(tmp_path)).scan(f"{site_server}/m/")
    r = out.report
    assert r["verdict"]["verdict"] == "suspicious"
    [f] = [f for b in r["blocks"] for f in b["findings"] if f["kind"] == "cloaking"]
    assert f["severity"] == "suspicious" and f["visitors"] == ["mobile-ios"]
    assert f["message"] == "Some visitors are sent to a different website"
    assert "/plain/" in f["snippet"]["text"] and "localhost" in f["snippet"]["text"]
    # The phone's page is the evidence: its source is kept with the finding.
    assert "pages/0/mobile-ios/source" in f["details"]["sources"]
    assert (tmp_path / "site-job" / "pages" / "0" / "mobile-ios" / "source" / "rendered.html.txt").is_file()


@requires_browser
@pytest.mark.asyncio
async def test_site_scan_budget_marks_not_checked(site_server, tmp_path):
    import time
    from mandacaru.src.scanner.site_engine import SiteScanner

    started = time.monotonic()
    out = await SiteScanner(_site_engine(tmp_path), budget_s=8, grace_s=1).scan(f"{site_server}/hang/")
    assert out.report["verdict"]["verdict"] == "couldnt_check"
    assert out.report["checked"]["not_checked"] >= 1
    loads = [l for p in out.report["checked"]["pages"] for l in p["loads"]]
    assert all((l["state"], l["reason"]) == ("not_checked", "budget") for l in loads)
    assert time.monotonic() - started < 15


@requires_browser
@pytest.mark.asyncio
async def test_site_scan_offsite_homepage_not_crawled(site_server, tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    out = await SiteScanner(_site_engine(tmp_path)).scan(f"{site_server}/to-other/")
    kinds = [f["kind"] for b in out.report["blocks"] for f in b["findings"]]
    assert "offsite_homepage" in kinds
    pages = [p["url"] for p in out.report["checked"]["pages"]]
    assert len(pages) == 2 and "/mandacaru-" in pages[1]   # only the probe after the homepage
    assert out.report["site"] == "127.0.0.1"
    assert out.report["notes"] == ["No pages could be picked because the homepage left the site"]
    assert out.redirect_chain is True


@requires_browser
@pytest.mark.asyncio
async def test_site_scan_falls_back_to_http_and_drops_the_https_set(site_server, tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    https = site_server.replace("http://", "https://")  # the server speaks plain HTTP: TLS fails
    out = await SiteScanner(_site_engine(tmp_path)).scan(f"{https}/plain/")
    r = out.report
    assert out.homepage_url == f"{site_server}/plain/" and r["notes"] == ["Checked over http"]
    assert r["verdict"]["verdict"] == "clean"
    home = r["checked"]["pages"][0]
    assert home["url"] == f"{site_server}/plain/" and len(home["loads"]) == 4
    assert all(l["state"] == "checked" for l in home["loads"])
    listed = {a["rel_path"] for a in out.artifact_manifest["artifacts"]}
    shots = {l["screenshot"] for p in r["checked"]["pages"] for l in p["loads"] if l["screenshot"]}
    assert listed == shots  # the failed https loads' screenshots are gone


def _checkout_pages(report):
    return [p for p in report["checked"]["pages"] if p.get("checkout")]


@requires_browser
@pytest.mark.asyncio
async def test_site_scan_loads_an_unpicked_woocommerce_checkout_once_before_the_probe(site_server, tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    report = (await SiteScanner(_site_engine(tmp_path)).scan(f"{site_server}/woo/")).report
    checkout = _checkout_pages(report)
    assert len(checkout) == 1 and checkout[0]["url"] == f"{site_server}/checkout/"
    assert [l["profile"] for l in checkout[0]["loads"]] == ["default"]
    assert checkout[0]["loads"][0]["state"] == "checked"
    assert (checkout[0]["checkout_state"], checkout[0]["checkout_landing"]) == ("loaded", None)
    assert checkout[0]["checkout_status"] == checkout[0]["loads"][0]["status"]
    assert report["checked"]["pages"][-1]["probe"] is True
    assert [p["index"] for p in report["checked"]["pages"]] == [0, 1, 2] and checkout[0]["index"] == 1
    assert report["verdict"]["verdict"] == "suspicious"
    assert [f["kind"] for b in report["blocks"] for f in b["findings"]] == ["card_inputs"]


@requires_browser
@pytest.mark.asyncio
async def test_site_scan_a_picked_checkout_keeps_its_three_profiles(site_server, tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    woo = (await SiteScanner(_site_engine(tmp_path)).scan(f"{site_server}/woo-linked/")).report
    [checkout] = _checkout_pages(woo)
    assert checkout["url"] == f"{site_server}/woo-linked/checkout/"
    assert [l["profile"] for l in checkout["loads"]] == ["default", "mobile-ios", "googlebot"]
    # No extra page: the same survey of the same site without the marker has as many pages.
    plain = (await SiteScanner(_site_engine(tmp_path)).scan(f"{site_server}/nowoo-linked/")).report
    assert len(woo["checked"]["pages"]) == len(plain["checked"]["pages"]) == 3
    assert _checkout_pages(plain) == []
    assert woo["verdict"]["verdict"] == plain["verdict"]["verdict"] == "clean"


@requires_browser
@pytest.mark.asyncio
async def test_site_scan_without_the_marker_a_checkout_link_is_nothing_special(site_server, tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    report = (await SiteScanner(_site_engine(tmp_path)).scan(f"{site_server}/plainshop/")).report
    assert _checkout_pages(report) == []
    assert [p["probe"] for p in report["checked"]["pages"]] == [False, False, True]


@requires_browser
@pytest.mark.asyncio
async def test_site_scan_a_checkout_that_redirects_to_the_cart_is_still_the_checkout_page(site_server, tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    report = (await SiteScanner(_site_engine(tmp_path)).scan(f"{site_server}/woo-redirect/")).report
    [checkout] = _checkout_pages(report)
    assert checkout["url"] == f"{site_server}/woo-redirect/checkout/"
    default = checkout["loads"][0]
    assert default["profile"] == "default" and default["state"] == "checked"
    assert default["landing"].endswith("/woo-redirect/cart/")
    # worded by where it landed: the cart, which was checked, never "your checkout page" alone
    assert checkout["checkout_state"] == "redirected"
    assert checkout["checkout_landing"] == default["landing"]


# ---------- the checkout test run, with a fake engine (no browser) ----------

WOO_10_8 = {"version": "10.8.0", "parts": [10, 8, 0], "source": "generator"}


class _FakeEngine:
    """Enough of MandacaruEngine for SiteScanner: browser sessions are counted, every load is a
    hand-made result, and a load with a checkout driver plays the driver's part."""

    def __init__(self, tmp_path, woocommerce=True, version=WOO_10_8, landing="https://shop.test/", run=None):
        from mandacaru.src.intelligence.scorer import MandacaruScorer

        self.task_id = "t"
        self.scorer = MandacaruScorer()
        self.yara_rules = None
        self.tmp_path = str(tmp_path)
        self.woocommerce, self.version, self.landing = woocommerce, version, landing
        self.run = run  # None: the driver's run ends at once; "hang": it never returns
        self.calls = []  # (url, profile, driver, browser, monotonic time)
        self.sessions = []  # "open n" / "close n"
        self.artifacts = self

    def create_task_folder(self, task_id):
        return self.tmp_path

    def get_task_manifest(self, task_id):
        return {"artifacts": []}

    async def host_allowed(self, host):
        return True

    def browser_session(self, checkout=False):
        from contextlib import asynccontextmanager

        class Proxy:
            blocked_hosts = []

        @asynccontextmanager
        async def session():
            n = sum(1 for s in self.sessions if s.startswith("open"))
            self.sessions.append("open {}".format(n))
            try:
                yield "browser {}".format(n), Proxy()
            finally:
                self.sessions.append("close {}".format(n))

        return session()

    async def _scan_in_context(self, browser, url, profile, task_folder, primary, options=None):
        import asyncio
        import time

        from mandacaru.src.scanner.models import ScanResult

        driver = options.checkout if options is not None else None
        self.calls.append((url, profile, driver, browser, time.monotonic()))
        final = self.landing if url.rstrip("/").endswith("shop.test") else url
        result = ScanResult(target_url=url, final_url=final)
        result.metadata = {"profile": profile, "main_status": 200, "served_bytes": 100, "links": [],
                           "page_signals": {"title": "Shop"}, "challenge": False, "injections": [],
                           "script_requests": [], "eval_stages": [], "woocommerce": self.woocommerce,
                           "woocommerce_version": self.version}
        if driver is not None:
            if self.run == "hang":
                await asyncio.sleep(3600)
            driver.checkout_url = driver.root + "checkout/"
            driver.record.update({"checkout_url": driver.checkout_url, "method": "stripe", "card_typed": True,
                                  "clicked": True, "order_request_failed": True})
            result.final_url = driver.checkout_url
            result.metadata.update({"checkout": driver.record,
                                    "checkout_requests": {"hits": [], "hits_more": 0, "requests": 4, "dropped": 0,
                                                          "blocked_after_arm": 1},
                                    "card_reads": {"reads": [], "dropped": 0, "unverifiable": None},
                                    "checkout_scripts": [], "checkout_scripts_more": 0})
        return result

    def drivers(self):
        return [c for c in self.calls if c[2] is not None]


@pytest.mark.asyncio
async def test_checkout_run_only_when_requested(tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    engine = _FakeEngine(tmp_path)
    out = await SiteScanner(engine).scan("https://shop.test/")
    assert engine.drivers() == [] and engine.sessions == ["open 0", "close 0"]
    assert out.report["checkout"] is None
    assert [p["index"] for p in out.report["checked"]["pages"]] == [0, 1, 2]  # checkout page, then the probe

    engine = _FakeEngine(tmp_path)
    out = await SiteScanner(engine).scan("https://shop.test/", checkout=True, checkout_card="6011111111111117")
    [(url, profile, driver, browser, _)] = engine.drivers()
    assert (url, profile, browser) == ("https://shop.test/", "default", "browser 1")  # its own browser session
    assert driver.card == "6011111111111117" and driver.store_host == "shop.test"
    assert driver.survey_checkout_url == "https://shop.test/checkout/"
    assert sorted(engine.sessions) == ["close 0", "close 1", "open 0", "open 1"]
    section = out.report["checkout"]
    assert (section["state"], section["version"], section["conditions"]["card_last4"]) == ("ran", WOO_10_8, "1117")
    assert section["summary"] == "No card theft was seen under these conditions."
    # the run is not a page: the checkout page and the probe keep their places, the probe last
    pages = out.report["checked"]["pages"]
    assert [p["index"] for p in pages] == [0, 1, 3] and pages[-1]["probe"] is True
    assert out.report["verdict"]["verdict"] == "clean"


@pytest.mark.asyncio
@pytest.mark.parametrize("version, why", [({"version": "10.7.9", "parts": [10, 7, 9], "source": "generator"},
                                           "Skipped: this check runs on WooCommerce 10.8 or later"),
                                          (None, "Skipped: couldn't read the WooCommerce version")])
async def test_checkout_run_skipped_old_version_never_touches_cart(tmp_path, version, why):
    from mandacaru.src.scanner.site_engine import SiteScanner

    engine = _FakeEngine(tmp_path, version=version)
    out = await SiteScanner(engine).scan("https://shop.test/", checkout=True)
    assert engine.drivers() == [] and engine.sessions == ["open 0", "close 0"]
    section = out.report["checkout"]
    assert (section["state"], section["reason"], section["version"], section["record"]) == ("skipped", why, version, None)
    assert [p["index"] for p in out.report["checked"]["pages"]] == [0, 1, 2]


@pytest.mark.asyncio
async def test_a_refused_homepage_is_not_called_not_woocommerce_or_clean(tmp_path):
    """The host answers every visitor but the iPhone with a 403 block page (four stores on the live
    instance, 2026-12-08): the report says the site refused the scanner, not that it isn't a store."""
    from mandacaru.src.scanner.site_engine import SiteScanner

    engine = _FakeEngine(tmp_path)
    load = engine._scan_in_context

    async def refusing(browser, url, profile, task_folder, primary, options=None):
        result = await load(browser, url, profile, task_folder, primary, options)
        if profile != "mobile-ios":
            result.metadata.update({"main_status": 403, "woocommerce": False, "woocommerce_version": None})
        return result

    engine._scan_in_context = refusing
    out = await SiteScanner(engine).scan("https://shop.test/", checkout=True)
    assert engine.drivers() == []
    assert out.report["checkout"]["state"] == "not_finished"
    assert (out.report["verdict"]["verdict"], out.report["verdict"]["summary"]) == (
        "couldnt_check", "This site refused our scanner")
    home = {l["profile"]: (l["state"], l["reason"]) for l in out.report["checked"]["pages"][0]["loads"]}
    assert home["default"] == ("not_checked", "refused") and home["mobile-ios"] == ("checked", None)
    # Other pages answering 403 keep their state: only the homepage's status is read this way.
    later = [l for page in out.report["checked"]["pages"][1:] for l in page["loads"] if l["profile"] == "default"]
    assert later and all(l["state"] == "checked" for l in later)


@pytest.mark.asyncio
async def test_checkout_run_not_woocommerce_never_touches_cart(tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    engine = _FakeEngine(tmp_path, woocommerce=False)
    out = await SiteScanner(engine).scan("https://shop.test/", checkout=True)
    assert engine.drivers() == [] and engine.sessions == ["open 0", "close 0"]
    assert (out.report["checkout"]["state"], out.report["checkout"]["reason"]) == ("not_woocommerce", None)
    # a store whose homepage was sent to another site isn't checked out either
    engine = _FakeEngine(tmp_path, landing="https://elsewhere.test/")
    out = await SiteScanner(engine).scan("https://shop.test/", checkout=True)
    assert engine.drivers() == [] and out.report["checkout"]["state"] == "not_woocommerce"


@pytest.mark.asyncio
async def test_checkout_run_starts_after_homepage_with_90s_deadline(tmp_path):
    import time

    from mandacaru.src.scanner.site_engine import SiteScanner

    engine = _FakeEngine(tmp_path)
    before = time.monotonic()
    await SiteScanner(engine).scan("https://shop.test/", checkout=True)
    after = time.monotonic()
    profiles = [c[1] for c in engine.calls]
    assert profiles[:4] == ["default", "mobile-ios", "googlebot", "search-clicker"]
    assert engine.calls[4][2] is not None  # the run is first in line once the homepage is done
    driver, started = engine.calls[4][2], engine.calls[4][4]
    assert started >= max(c[4] for c in engine.calls[:4])
    assert before + 90 <= driver.deadline <= after + 90

    # never past the survey's own budget
    engine = _FakeEngine(tmp_path)
    before = time.monotonic()
    await SiteScanner(engine, budget_s=30).scan("https://shop.test/", checkout=True)
    after = time.monotonic()
    driver = engine.drivers()[0][2]
    assert before + 30 <= driver.deadline <= after + 30


@pytest.mark.asyncio
async def test_checkout_run_root_is_the_post_redirect_landing(tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    engine = _FakeEngine(tmp_path, landing="https://shop.test:8443/")
    await SiteScanner(engine).scan("http://shop.test/", checkout=True)
    [(url, _, driver, _, _)] = engine.drivers()
    assert driver.root == "https://shop.test:8443/" and url == "https://shop.test:8443/"


@pytest.mark.asyncio
async def test_checkout_run_root_drops_userinfo_and_keeps_the_landing_host(tmp_path):
    """The landing is page-supplied: its userinfo never reaches the run's root. Its host (www twin
    included) is kept, so the add-to-cart GET isn't redirected between apex and www."""
    from mandacaru.src.scanner.site_engine import SiteScanner

    engine = _FakeEngine(tmp_path, landing="https://user:pw@WWW.shop.test:8443/x")
    await SiteScanner(engine).scan("https://shop.test/", checkout=True)
    [(url, _, driver, _, _)] = engine.drivers()
    assert driver.root == "https://www.shop.test:8443/" and url == driver.root


@pytest.mark.asyncio
async def test_checkout_run_does_not_start_on_a_landing_whose_port_does_not_parse(tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    engine = _FakeEngine(tmp_path, landing="https://shop.test:99999/")
    out = await SiteScanner(engine).scan("https://shop.test/", checkout=True)
    assert engine.drivers() == [] and out.report["checkout"]["state"] == "not_finished"


@pytest.mark.asyncio
async def test_checkout_run_budget_cut_reports_not_finished_and_verdict_unchanged(tmp_path):
    from mandacaru.src.scanner.site_engine import SiteScanner

    engine = _FakeEngine(tmp_path, run="hang")
    out = await SiteScanner(engine, budget_s=1.0, grace_s=0.2).scan("https://shop.test/", checkout=True)
    assert len(engine.drivers()) == 1
    assert sorted(engine.sessions) == ["close 0", "close 1", "open 0", "open 1"]  # the run's session was closed
    section = out.report["checkout"]
    assert (section["state"], section["record"], section["summary"]) == ("not_finished", None, None)
    assert out.report["blocks"] == []
    assert out.report["verdict"]["verdict"] == "clean"
    assert out.report["checked"]["not_checked"] == 0
