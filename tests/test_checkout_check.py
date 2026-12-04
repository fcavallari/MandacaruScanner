"""The checkout test run's driver (checkout_check.py), from the cart to the loaded checkout.

The browser tests run the engine's whole `_scan_in_context` with `LoadOptions(site=True,
checkout=CheckoutDriver(...))` against `checkout_server`, in full Chromium (`BROWSER_CHANNEL=chromium`,
the shipped build's out-of-process iframes), and skip when it can't launch. The server's request log
is the ground truth for what was requested. No test here arms the gate or clicks (Task 8).
"""
import time

import pytest

from _support import _site_engine, checkout_server  # noqa: F401

CARD = "5555555555554444"


async def _run(server, flavour, tmp_path, monkeypatch, engine=None, driver=None, deadline_s=60.0):
    """One checkout load of `flavour` through the engine. Returns (result, driver)."""
    from playwright.async_api import Error as PlaywrightError
    from mandacaru.src.scanner.checkout_check import CheckoutDriver
    from mandacaru.src.scanner.engine import LoadOptions

    monkeypatch.setenv("BROWSER_CHANNEL", "chromium")
    engine = engine or _site_engine(tmp_path)
    root = server.root(flavour)
    driver = driver or CheckoutDriver(root, "127.0.0.1", CARD, time.monotonic() + deadline_s)
    launched = False
    try:
        async with engine.browser_session() as (browser, _proxy):
            launched = True
            result = await engine._scan_in_context(
                browser, root, "default", engine.artifacts.create_task_folder("checkout-job"), primary=False,
                options=LoadOptions(site=True, shot_dir="pages/9/checkout", full_page=False, checkout=driver))
    except PlaywrightError as exc:
        if not launched:
            pytest.skip(f"full Chromium can't launch: {str(exc)[:200]}")
        raise
    return result, driver


def _steps(record):
    return [(s["step"], s["ok"]) for s in record["steps"]]


def _adds(server, flavour):
    return [a for a in server.adds if a["flavour"] == flavour]


def _checkout_gets(server, flavour):
    return [r for r in server.requests(flavour) if r["path"].endswith(("/checkout/", "/kasse/"))]


# ---------- browser: the engine with a driver ----------

@pytest.mark.asyncio
async def test_reaches_block_checkout_with_one_cart_item(checkout_server, tmp_path, monkeypatch):
    r, driver = await _run(checkout_server, "block", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record is driver.record
    assert record["kind"] == "block" and record["stopped"] is None
    assert _steps(record) == [("product", True), ("cart", True), ("checkout", True)]
    assert record["product"] == {"name": "Test Mug", "price": "500"}
    assert record["card_last4"] == "4444" and record["clicked"] is False and record["filled"] == []
    assert [a["set"] for a in _adds(checkout_server, "block")] == [True]  # the cookie was set exactly once
    assert r.final_url == f"{checkout_server.base}/block/checkout/"
    assert "checkout_prepare_only" not in r.metadata
    assert "click_probe" not in r.metadata  # no click probe on a checkout run
    # The gate recorded the page's own requests (the cart batch POST); no bodies are stored.
    reqs = r.metadata["checkout_requests"]
    assert reqs["requests"] >= 2 and reqs["dropped"] == 0 and reqs["blocked_after_arm"] == 0
    assert reqs["hits"] == [] and reqs["hits_more"] == 0
    assert set(reqs) == {"hits", "hits_more", "requests", "dropped", "blocked_after_arm"}
    # The card-read hooks' binding round trip is in the seal's warm-up: no stage on a clean page.
    assert r.metadata["eval_stages"] == []
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_reaches_classic_checkout(checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record["kind"] == "classic" and record["stopped"] is None
    assert _steps(record) == [("product", True), ("cart", True), ("checkout", True)]
    assert record["checkout_url"] == f"{checkout_server.base}/classic/checkout/"
    assert r.metadata["card_inputs"]["present"] == 3  # the phase-1 checks ran on the checkout page
    assert r.metadata["eval_stages"] == []
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_no_purchasable_product_stops_before_cart(checkout_server, tmp_path, monkeypatch):
    for flavour in ("soldout", "variable"):
        r, driver = await _run(checkout_server, flavour, tmp_path, monkeypatch)
        record = r.metadata["checkout"]
        assert driver.stopped == record["stopped"] == "no_product"
        assert _steps(record) == [("product", False)]
        assert record["product"] is None and record["kind"] is None
        assert _adds(checkout_server, flavour) == []  # no add-to-cart hit
        assert not any("add-to-cart" in q["query"] for q in checkout_server.requests(flavour))


@pytest.mark.asyncio
async def test_login_redirect_stops(checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "login", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record["stopped"] == "login" and record["kind"] is None
    assert _steps(record) == [("product", True), ("cart", True), ("checkout", False)]
    assert record["filled"] == []
    assert r.final_url == f"{checkout_server.base}/login/my-account/"


@pytest.mark.asyncio
async def test_coming_soon_and_challenge_stop(checkout_server, tmp_path, monkeypatch):
    for flavour, reason in (("soon", "not_open"), ("cf", "challenge")):
        r, _ = await _run(checkout_server, flavour, tmp_path, monkeypatch)
        record = r.metadata["checkout"]
        assert record["stopped"] == reason, flavour
        assert _steps(record) == [("product", True), ("cart", True), ("checkout", False)]
    assert r.metadata["challenge"] is True  # the cf flavour: the engine's own reading agrees


@pytest.mark.asyncio
async def test_add_to_cart_is_never_loaded_twice(checkout_server, tmp_path, monkeypatch):
    await _run(checkout_server, "classic", tmp_path, monkeypatch)  # the module-scoped log may hold earlier runs
    before = len(_adds(checkout_server, "classic"))
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch)
    assert r.metadata["checkout"]["kind"] == "classic"
    added = _adds(checkout_server, "classic")[before:]
    assert [a["set"] for a in added] == [True]  # one request in this run, and it was the one that added
    # The page itself never asked for the add-to-cart URL either (only ctx.request did, once).
    assert sum("add-to-cart" in q["query"] for q in checkout_server.requests("classic")) == before + 1


@pytest.mark.asyncio
async def test_follows_the_carts_checkout_link_to_a_translated_slug(checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "kasse", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record["kind"] == "classic" and record["stopped"] is None
    assert record["checkout_url"] == f"{checkout_server.base}/kasse/kasse/"
    assert not any(q["path"] == "/kasse/checkout/" for q in checkout_server.requests("kasse"))


@pytest.mark.asyncio
async def test_cart_link_to_another_site_is_never_followed(checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "offsite", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record["kind"] == "classic"
    assert record["checkout_url"] == f"{checkout_server.base}/offsite/checkout/"  # the fallback
    assert not any(q["path"].startswith("/offsite/") for q in checkout_server.requests(host="localhost"))


@pytest.mark.asyncio
async def test_prepare_stop_does_not_navigate(checkout_server, tmp_path, monkeypatch):
    before = len(checkout_server.requests("soldout"))  # the module-scoped log may hold earlier runs
    r, _ = await _run(checkout_server, "soldout", tmp_path, monkeypatch)
    assert r.metadata["checkout_prepare_only"] is True
    assert r.metadata["checkout"]["stopped"] == "no_product"
    assert r.final_url == checkout_server.root("soldout")
    assert _checkout_gets(checkout_server, "soldout") == []  # no goto to any checkout URL
    # Nothing was loaded in a page at all: only the Store API query reached the store.
    assert [q["path"] for q in checkout_server.requests("soldout")[before:]] == [
        "/soldout/wp-json/wc/store/v1/products"]
    assert "checkout_requests" not in r.metadata and "eval_stages" not in r.metadata


@pytest.mark.asyncio
async def test_gate_runs_with_eval_capture_and_the_pinned_proxy_path(checkout_server, tmp_path, monkeypatch):
    """The shipped shape: the default egress policy (host_is_public, so the proxy takes its pinned
    path) with loopback counted as public, EvalCapture's Debugger on the gate's page session, the
    card watchers attached, and a cross-site (out-of-process) iframe on the checkout."""
    from mandacaru.src.scanner import netguard
    from mandacaru.src.scanner.artifacts import ArtifactManager
    from mandacaru.src.scanner.checkout_check import CheckoutDriver
    from mandacaru.src.scanner.engine import MandacaruEngine
    from mandacaru.src.scanner.netguard import host_is_public

    real = netguard.is_public_ip
    monkeypatch.setattr(netguard, "is_public_ip", lambda a: a.split("%")[0] in ("127.0.0.1", "::1") or real(a))
    engine = MandacaruEngine(task_id="checkout-job", timeout_ms=10000)
    engine.artifacts = ArtifactManager(base_dir=str(tmp_path))
    assert engine.host_allowed is host_is_public

    class Spy(CheckoutDriver):
        async def exercise(self, page, cdp, gate, frame_id):
            self.gate, self.cdp = gate, cdp
            await super().exercise(page, cdp, gate, frame_id)

    driver = Spy(checkout_server.root("extras"), "127.0.0.1", CARD, time.monotonic() + 60)
    r, _ = await _run(checkout_server, "extras", tmp_path, monkeypatch, engine=engine, driver=driver)
    assert driver.host_allowed is host_is_public  # the engine handed the driver its policy
    assert r.metadata["checkout"]["kind"] == "classic"
    gate = driver.gate
    assert gate.confirmed and gate.problems == []
    assert driver.cdp is gate.cdp  # the engine's CDP session is the gate's page session
    # The frame's document is requested from the page; what it sends itself comes on its own target.
    assert any("localhost" in q.url and "/frame.html" in q.url for q in gate.requests)
    assert any(q.target == "iframe" and "/collect" in q.url for q in gate.requests)
    assert any(q.target == "page" and "update_order_review" in q.url for q in gate.requests)
    assert any("6 * 7" in stage["context"]["text"] for stage in r.metadata["eval_stages"])
    assert "blocked_hosts" not in r.metadata and "guard_blocked_hosts" not in r.metadata
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_survey_load_without_a_driver_is_unchanged(checkout_server, tmp_path, monkeypatch):
    """No driver: the EgressGuard path, the click probe, no checkout metadata, nothing added to a cart."""
    from playwright.async_api import Error as PlaywrightError
    from mandacaru.src.scanner.engine import LoadOptions

    monkeypatch.setenv("BROWSER_CHANNEL", "chromium")
    engine = _site_engine(tmp_path)
    before = len(checkout_server.adds)
    launched = False
    try:
        async with engine.browser_session() as (browser, _):
            launched = True
            r = await engine._scan_in_context(browser, checkout_server.root("classic"), "default",
                                              engine.artifacts.create_task_folder("j"), primary=True,
                                              options=LoadOptions(site=True))
    except PlaywrightError as exc:
        if not launched:
            pytest.skip(f"full Chromium can't launch: {str(exc)[:200]}")
        raise
    assert "checkout" not in r.metadata and "checkout_requests" not in r.metadata
    assert r.metadata["click_probe"] in ("clicked", "skipped")
    assert len(checkout_server.adds) == before
    assert r.metadata["woocommerce"] is True


# ---------- no browser ----------

@pytest.mark.asyncio
async def test_deadline_passed_stops_before_any_request():
    from mandacaru.src.scanner.checkout_check import STOP_REASONS, CheckoutDriver

    driver = CheckoutDriver("https://shop.example/", "shop.example", CARD, time.monotonic() - 1)
    assert await driver.prepare(None) is False  # never touches ctx
    assert driver.stopped == "deadline" and _steps(driver.record) == [("product", False)]
    assert STOP_REASONS["deadline"] == "The check ran out of time"


def test_stop_reasons_copy():
    from mandacaru.src.scanner.checkout_check import STOP_REASONS

    assert STOP_REASONS == {
        "no_product": "No purchasable product",
        "cart_empty": "The product couldn't be added to the cart",
        "login": "The checkout asks visitors to log in",
        "not_open": "The store isn't open to visitors",
        "challenge": "A bot check kept the check out",
        "no_checkout": "The checkout page didn't load",
        "deadline": "The check ran out of time",
    }


def test_link_extraction_reads_real_woocommerce_shapes():
    from mandacaru.src.scanner.checkout_check import anchor_hrefs, cart_url_param

    html = ('<script>var wc_add_to_cart_params = {"ajax_url":"\\/wp-admin\\/admin-ajax.php",'
            '"cart_url":"https:\\/\\/shop.example\\/carrinho\\/","is_cart":""};</script>'
            '<a href="https://shop.example/finalizar-compra/?a=1&amp;b=2" class="checkout-button button alt wc-forward">Go</a>'
            "<a class='wc-block-cart__submit-button' href='/kasse/'>Go</a>"
            '<a href="/nope/" class="checkout-button-not">x</a>')
    assert cart_url_param(html) == "https://shop.example/carrinho/"
    assert anchor_hrefs(html, ("checkout-button", "wc-block-cart__submit-button")) == [
        "https://shop.example/finalizar-compra/?a=1&b=2", "/kasse/"]
    assert anchor_hrefs("<a " + "x" * 10000 + ">", ("checkout-button",)) == []
    assert cart_url_param('"cart_url":"' + "a" * 5000) is None


@pytest.mark.asyncio
async def test_allowed_keeps_to_the_store_and_its_port():
    from mandacaru.src.scanner.checkout_check import CheckoutDriver

    async def allow(host):
        return True

    driver = CheckoutDriver("https://shop.example/", "shop.example", CARD, time.monotonic() + 30, host_allowed=allow)
    assert await driver._allowed("https://shop.example/checkout/")
    assert await driver._allowed("https://www.shop.example/kasse/")
    assert not await driver._allowed("https://evil.example/checkout/")
    assert not await driver._allowed("https://shop.example:8443/checkout/")
    assert not await driver._allowed("javascript:alert(1)")

    async def deny(host):
        return False

    driver.host_allowed = deny
    assert not await driver._allowed("https://shop.example/checkout/")
