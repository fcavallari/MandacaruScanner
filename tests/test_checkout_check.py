"""The checkout test run's driver (checkout_check.py): from the cart to Place Order.

The browser tests run the engine's whole `_scan_in_context` with `LoadOptions(site=True,
checkout=CheckoutDriver(...))` against `checkout_server`, in full Chromium (`BROWSER_CHANNEL=chromium`,
the shipped build's out-of-process iframes), and skip when it can't launch. One test runs the guard
under the default build too. The server's request log is the ground truth for what was requested,
and its per-method order counter (`order_hits()`, module-scoped) must stay empty in every test.
"""
import json
import time

import pytest

from _support import _site_engine, checkout_server  # noqa: F401

CARD = "5555555555554444"
FILLED = ["billing_first_name", "billing_last_name", "billing_address_1", "billing_city", "billing_postcode",
          "billing_phone", "email", "card_number", "card_expiry", "card_cvc", "terms"]
BLOCK_FILLED = ["billing_first_name", "shipping_first_name", "billing_last_name", "shipping_last_name",
                "shipping_address_1", "shipping_city", "shipping_postcode", "shipping_phone", "email",
                "card_number", "card_expiry", "card_cvc", "terms"]


async def _run(server, flavour, tmp_path, monkeypatch, engine=None, driver=None, deadline_s=60.0, skim=None,
               channel="chromium", click_wait_s=1.5):
    """One checkout load of `flavour` through the engine. Returns (result, driver). `skim` adds
    `?skim=<name>` to the checkout URL the driver found; `channel` None runs the default build."""
    from playwright.async_api import Error as PlaywrightError
    from mandacaru.src.scanner import checkout_check
    from mandacaru.src.scanner.checkout_check import CheckoutDriver
    from mandacaru.src.scanner.engine import LoadOptions

    if channel:
        monkeypatch.setenv("BROWSER_CHANNEL", channel)
    else:
        monkeypatch.delenv("BROWSER_CHANNEL", raising=False)
    monkeypatch.setattr(checkout_check, "CLICK_WAIT_S", click_wait_s, raising=False)
    monkeypatch.setattr(checkout_check, "LINGER_S", 0.0, raising=False)
    engine = engine or _site_engine(tmp_path)
    root = server.root(flavour)

    class Skim(CheckoutDriver):
        async def prepare(self, ctx):
            ok = await super().prepare(ctx)
            if ok and skim:
                self.checkout_url += "?skim=" + skim
                self.record["checkout_url"] = self.checkout_url
            return ok

    driver = driver or Skim(root, "127.0.0.1", CARD, time.monotonic() + deadline_s)
    launched = False
    try:
        async with engine.browser_session(checkout=True) as (browser, _proxy):
            launched = True
            result = await engine._scan_in_context(
                browser, root, "default", engine.artifacts.create_task_folder("checkout-job"), primary=False,
                options=LoadOptions(site=True, shot_dir="pages/9/checkout", full_page=False, checkout=driver))
    except PlaywrightError as exc:
        if not launched:
            pytest.skip(f"the browser can't launch: {str(exc)[:200]}")
        raise
    return result, driver


def _provider_localhost(monkeypatch):
    """The checkout snapshot counts the fixture's localhost frame as a payment provider's.
    card_match's request classes are untouched: localhost stays "other" there."""
    from mandacaru.src.scanner import card_read

    real = card_read.is_payment_provider_host
    monkeypatch.setattr(card_read, "is_payment_provider_host", lambda host: host == "localhost" or real(host))


def _collected(server, since):
    return server.collected[since:]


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
    assert _steps(record) == [("product", True), ("cart", True), ("checkout", True), ("methods", True),
                              ("fill", True), ("guard", True), ("click", True)]
    assert record["product"] == {"name": "Test Mug", "price": "500"}
    assert record["card_last4"] == "4444" and record["clicked"] is True and record["filled"] == BLOCK_FILLED
    assert [a["set"] for a in _adds(checkout_server, "block")] == [True]  # the cookie was set exactly once
    assert r.final_url == f"{checkout_server.base}/block/checkout/"
    assert "checkout_prepare_only" not in r.metadata
    assert "click_probe" not in r.metadata  # no click probe on a checkout run
    # The gate recorded the page's own requests (the cart batch POST); no bodies are stored.
    reqs = r.metadata["checkout_requests"]
    assert reqs["requests"] >= 2 and reqs["dropped"] == 0 and reqs["blocked_after_arm"] >= 1
    assert reqs["hits"] == [] and reqs["hits_more"] == 0
    assert set(reqs) == {"hits", "hits_more", "requests", "dropped", "blocked_after_arm", "bodies_unread"}
    assert reqs["bodies_unread"] == 0
    # The card-read hooks' binding round trip is in the seal's warm-up: no stage on a clean page.
    assert r.metadata["eval_stages"] == []
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_reaches_classic_checkout(checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record["kind"] == "classic" and record["stopped"] is None
    assert _steps(record)[:3] == [("product", True), ("cart", True), ("checkout", True)]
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
async def test_hidden_checkout_login_form_does_not_stop_the_run(checkout_server, tmp_path, monkeypatch):
    """WooCommerce renders its returning-customer login form, hidden, above a guest checkout when
    login or registration at checkout is on: that is a checkout, not a login wall."""
    r, _ = await _run(checkout_server, "loginform", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record["stopped"] is None and record["kind"] == "classic"
    assert _steps(record) == [("product", True), ("cart", True), ("checkout", True), ("methods", True),
                              ("fill", True), ("guard", True), ("click", True)]
    assert record["card_typed"] is True and record["order_request_failed"] is True
    assert checkout_server.order_hits() == {}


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
async def test_block_cart_without_a_proceed_link_uses_wc_settings_checkout_page(checkout_server, tmp_path,
                                                                                 monkeypatch):
    """A block cart's served HTML has no Proceed link; wcSettings.storePages names the checkout page,
    localized slug included. The /checkout/ guess (a 404 here) is never requested."""
    r, _ = await _run(checkout_server, "blockkasse", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record["checkout_url"] == f"{checkout_server.base}/blockkasse/kasse/"
    assert record["kind"] == "block" and record["stopped"] is None
    assert record["clicked"] is True and record["order_request_failed"] is True
    assert not any(q["path"] == "/blockkasse/checkout/" for q in checkout_server.requests("blockkasse"))
    assert checkout_server.order_hits() == {}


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


# ---------- browser: methods, form, guard and click (Task 8) ----------

def _no_card_in(metadata):
    """The full test number is nowhere in what the load stores."""
    text = json.dumps(metadata, default=str)
    return CARD not in text and " ".join([CARD[i:i + 4] for i in range(0, 16, 4)]) not in text


@pytest.mark.asyncio
@pytest.mark.parametrize("flavour", ["classic", "block"])
async def test_guard_holds_order_endpoint_never_reached(checkout_server, tmp_path, monkeypatch, flavour):
    from mandacaru.src.scanner.checkout_check import CLICK_WAIT_S

    assert CLICK_WAIT_S == 5.0  # the spec's wait after the click
    adds = len(_adds(checkout_server, flavour))
    r, _ = await _run(checkout_server, flavour, tmp_path, monkeypatch, click_wait_s=CLICK_WAIT_S)
    record = r.metadata["checkout"]
    assert record["stopped"] is None and record["kind"] == flavour
    assert _steps(record) == [("product", True), ("cart", True), ("checkout", True), ("methods", True),
                              ("fill", True), ("guard", True), ("click", True)]
    assert record["methods"] == ["cod", "testcard"] and record["method"] == "testcard"
    assert record["filled"] == (FILLED if flavour == "classic" else BLOCK_FILLED)
    assert record["card_typed"] is True
    assert [s["after"] for s in record["snapshots"]] == ["load", "cod", "testcard", "click"]
    assert all(s["card_inputs"] == 3 and s["provider_frames"] == [] for s in record["snapshots"])
    assert record["guard"]["confirmed"] is True and record["guard"]["blocked_after_arm"] >= 1
    assert record["guard"]["blocked_after_arm"] == r.metadata["checkout_requests"]["blocked_after_arm"]
    assert record["cover"] == {"point": record["cover"]["point"], "covered": False, "by": ""}
    assert record["cover"]["point"] is not None
    assert record["clicked"] is True and record["order_request_failed"] is True
    assert record["not_clicked"] is None and record["no_submit"] is False
    assert record["steps"][-1] == {"step": "click", "ok": True, "why": "the order request was blocked"}
    assert checkout_server.order_hits() == {}  # zero requests of ANY method at the order endpoints
    assert len(_adds(checkout_server, flavour)) == adds + 1  # nothing after prepare added to the cart again
    assert r.metadata["checkout_requests"]["hits"] == []  # the order request itself is the store's own route
    assert r.metadata["card_reads"]["dropped"] == 0 and "card_reads_incomplete" not in record
    assert all(read["owner"] != "unknown" for read in r.metadata["card_reads"]["reads"])
    assert r.metadata["checkout_scripts"] == [] and r.metadata["checkout_scripts_more"] == 0  # inline only
    assert r.metadata["eval_stages"] == []  # the driver ran nothing in the page's main world
    assert _no_card_in(r.metadata)


@pytest.mark.asyncio
async def test_guard_holds_under_the_default_build(checkout_server, tmp_path, monkeypatch):
    """The same run in the default build (chrome-headless-shell, no BROWSER_CHANNEL): the gate still
    confirms, the click happens and the order endpoint sees nothing."""
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, channel=None, click_wait_s=5.0)
    record = r.metadata["checkout"]
    assert record["guard"] == {"confirmed": True, "blocked_after_arm": record["guard"]["blocked_after_arm"]}
    assert record["clicked"] is True and record["order_request_failed"] is True and record["no_submit"] is False
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_counterfeit_form_after_method_overlay_and_post(checkout_server, tmp_path, monkeypatch):
    _provider_localhost(monkeypatch)
    since = len(checkout_server.collected)
    r, _ = await _run(checkout_server, "provider", tmp_path, monkeypatch, skim="fakeform")
    record = r.metadata["checkout"]
    assert record["methods"] == ["cod", "woocommerce_payments"] and record["method"] == "woocommerce_payments"
    load, _cod, chosen = record["snapshots"][:3]
    assert load["card_inputs"] == 0 and load["provider_frames"] == [{"host": "localhost", "visible": False}]
    assert chosen["after"] == "woocommerce_payments" and chosen["card_inputs"] > 0
    assert chosen["provider_frames"] == [{"host": "localhost", "visible": False}]  # the skimmer hid it
    assert record["card_typed"] is True  # into the skimmer's own inputs, in the top document
    assert record["cover"]["covered"] is True and record["cover"]["by"].startswith("div#fx-cover")
    assert record["clicked"] is True and record["order_request_failed"] is True  # its layer passed the click on
    hits = r.metadata["checkout_requests"]["hits"]
    assert any(h["class"] == "other" and h["encoding"] == "plain" and h["host"] == "localhost" for h in hits)
    assert {h["phase"] for h in hits} == {"before", "after"}  # on blur, then on its layer's click (failed)
    assert any(read["owner"] == "unknown" for read in r.metadata["card_reads"]["reads"])
    assert [c["query"] for c in _collected(checkout_server, since)] == [""]  # the POST after arming never left
    assert checkout_server.order_hits() == {}
    assert _no_card_in(r.metadata)


@pytest.mark.asyncio
async def test_blur_send_before_arming_is_still_seen(checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="blur")
    hits = r.metadata["checkout_requests"]["hits"]
    assert len(hits) == 1 and hits[0]["phase"] == "before" and hits[0]["class"] == "other"
    assert hits[0]["method"] == "POST" and hits[0]["url"] == f"{checkout_server.cross}/collect?k=blur"
    assert "4444" in hits[0]["snippet"]["text"] and CARD not in json.dumps(hits)
    vias = {read["via"] for read in r.metadata["card_reads"]["reads"] if read["owner"] == "unknown"}
    assert "value" in vias
    entry = next(e for e in r.metadata["checkout_scripts"] if e["url"].endswith("/skim/blur.js"))
    assert entry["group"] == "other" and entry["label"] == "unknown" and entry["after_method"] is False
    assert entry["sha256"] and len(entry["sha256"]) == 64
    assert r.metadata["checkout"]["clicked"] is True and checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_blob_bodies_from_fetch_and_send_beacon_are_searched(checkout_server, tmp_path, monkeypatch):
    """A Blob body comes to the gate without inline bytes; the gate reads it before settling."""
    since = len(checkout_server.collected)
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="blob")
    sent = {c["query"]: c["body"] for c in _collected(checkout_server, since)}
    assert CARD.encode() in sent.get("k=blobfetch", b"") and CARD.encode() in sent.get("k=beacon", b"")
    hits = r.metadata["checkout_requests"]["hits"]
    assert sorted(h["url"] for h in hits) == [f"{checkout_server.cross}/collect?k=beacon",
                                              f"{checkout_server.cross}/collect?k=blobfetch"]
    assert all(h["class"] == "other" and h["phase"] == "before" for h in hits)
    assert r.metadata["checkout_requests"]["bodies_unread"] == 0
    assert _no_card_in(r.metadata) and checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_xor_send_only_card_read_fires(checkout_server, tmp_path, monkeypatch):
    since = len(checkout_server.collected)
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="xor")
    assert r.metadata["checkout_requests"]["hits"] == []
    assert any(c["query"] == "k=xor" for c in _collected(checkout_server, since))  # it did send, encoded
    unknown = [read for read in r.metadata["card_reads"]["reads"] if read["owner"] == "unknown"]
    assert any(read["via"] == "value" and read["first_unknown"].endswith("/skim/xor.js") for read in unknown)
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_send_to_store_admin_ajax_is_store_other(checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="self")
    hits = r.metadata["checkout_requests"]["hits"]
    assert [(h["class"], h["url"]) for h in hits] == [("store_other", f"{checkout_server.base}/wp-admin/admin-ajax.php")]
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_trusted_keystrokes_reach_a_keydown_skimmer(checkout_server, tmp_path, monkeypatch):
    """The fields are typed with real key events, so a skimmer that reads trusted keydowns gets the number."""
    since = len(checkout_server.collected)
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="keys")
    record = r.metadata["checkout"]
    assert record["card_typed"] is True and "card_number" in record["keyboard"]
    sent = [c["body"] for c in _collected(checkout_server, since) if c["query"] == "k=keys"]
    assert sent == [b"k=" + CARD.encode()]
    hits = r.metadata["checkout_requests"]["hits"]
    assert any(h["class"] == "other" and h["url"].endswith("/collect?k=keys") for h in hits)
    assert record["clicked"] is True and checkout_server.order_hits() == {}
    assert r.metadata["eval_stages"] == [] and _no_card_in(r.metadata)


@pytest.mark.asyncio
async def test_skimmer_silent_for_automation_fires_for_the_checkout_browser(checkout_server, tmp_path, monkeypatch):
    """navigator.webdriver is false in the checkout run's browser, which looks like Windows in the
    store's time zone."""
    since = len(checkout_server.collected)
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="nowebdriver")
    sent = [c["body"] for c in _collected(checkout_server, since) if c["query"] == "k=nowebdriver"]
    assert len(sent) == 1 and sent[0].startswith(b"num=" + CARD.encode())
    assert b"&p=Win32" in sent[0] and b"&tz=UTC" not in sent[0]
    assert any(h["url"].endswith("/collect?k=nowebdriver") for h in r.metadata["checkout_requests"]["hits"])
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_card_form_injected_after_the_mouse_moves_is_filled(checkout_server, tmp_path, monkeypatch):
    since = len(checkout_server.collected)
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="late")
    record = r.metadata["checkout"]
    assert record["mouse_moved"] is True
    sent = [c["body"] for c in _collected(checkout_server, since) if c["query"] == "k=late"]
    assert sent and sent[-1] == b"cc=" + CARD.encode()
    assert any(h["url"].endswith("/collect?k=late") for h in r.metadata["checkout_requests"]["hits"])
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_card_form_known_only_by_placeholders_is_filled(checkout_server, tmp_path, monkeypatch):
    """A fake form whose inputs say what they take only in their placeholders is typed into too."""
    since = len(checkout_server.collected)
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="plainform")
    record = r.metadata["checkout"]
    assert record["card_by_label"] == ["card_number", "card_expiry", "card_cvc"]
    sent = {c["query"]: c["body"] for c in _collected(checkout_server, since) if c["query"].startswith("k=plain")}
    assert sent.get("k=plain") == b"cc=" + CARD.encode()
    assert sent.get("k=plain2") == b"ex=12 / 34&cv=123"
    assert any(h["url"].endswith("/collect?k=plain") for h in r.metadata["checkout_requests"]["hits"])
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_late_card_form_known_only_by_placeholders_is_waited_for(checkout_server, tmp_path, monkeypatch):
    """The card method has only a provider's frame, no card input of its own (``provider``, as
    juan-bernal.com's hidden Stripe form): a fake form known only by its placeholders, put in 4 s
    after a method is chosen, is seen as card inputs (by the methods loop or the injection wait,
    whichever comes later than it) and the number is typed into it."""
    since = len(checkout_server.collected)
    r, _ = await _run(checkout_server, "provider", tmp_path, monkeypatch, skim="lateplain")
    record = r.metadata["checkout"]
    assert record["card_by_label"] == ["card_number", "card_expiry", "card_cvc"]
    sent = [c["body"] for c in _collected(checkout_server, since) if c["query"] == "k=lateplain"]
    assert sent and sent[-1] == b"cc=" + CARD.encode()
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_card_form_rerendered_by_the_details_is_read_again(checkout_server, tmp_path, monkeypatch):
    """Typing the details takes the fake form out and puts a new one in: the card inputs are read
    after the details, so the number goes into the form that is on the page."""
    since = len(checkout_server.collected)
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="replain")
    record = r.metadata["checkout"]
    assert record["card_by_label"] == ["card_number", "card_expiry", "card_cvc"]
    sent = [c["body"] for c in _collected(checkout_server, since) if c["query"] == "k=replain"]
    assert sent and sent[-1] == b"cc=" + CARD.encode()
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_lone_card_number_label_gets_nothing(checkout_server, tmp_path, monkeypatch):
    """A "Card number" field with no expiry or code beside it (a loyalty card) is not a card form:
    the test number is never typed into it."""
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="loyalty")
    record = r.metadata["checkout"]
    assert record["card_by_label"] == []
    assert record["card_typed"] is True  # the store's own named card inputs still are
    assert not any(c["query"] == "k=loyal" and c["body"] != b"v=" for c in checkout_server.collected)
    assert checkout_server.order_hits() == {}


def test_card_label_role_reads_placeholders():
    from mandacaru.src.scanner.checkout_check import card_label_role

    assert card_label_role("Card number ") == "card_number"
    assert card_label_role("Número de tarjeta") == "card_number"
    assert card_label_role("Kartennummer") == "card_number"
    assert card_label_role("MM / YY") == "card_expiry"
    assert card_label_role("MM/AA") == "card_expiry"
    assert card_label_role("Expiry date") == "card_expiry"
    assert card_label_role("CVV") == "card_cvc"
    assert card_label_role("Security code") == "card_cvc"
    from mandacaru.src.scanner.checkout_check import card_form_roles

    assert card_form_roles(["card_number", "card_cvc"]) and card_form_roles(["card_expiry", "card_number"])
    assert not card_form_roles(["card_number"]) and not card_form_roles(["card_expiry", "card_cvc", None])
    for other in ("Search here...", "Your card number is safe with us",
                  "Gift card", "Coupon code", "Expressway", "", None):
        assert card_label_role(other) is None


@pytest.mark.asyncio
async def test_card_kept_in_storage_is_found(checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="stash")
    record = r.metadata["checkout"]
    assert r.metadata["checkout_requests"]["hits"] == []
    assert record["card_stored"] == [{"where": "localStorage", "key": "_wcx", "encoding": "base64"}]
    assert _no_card_in(r.metadata) and checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_clean_checkout_with_gtm_and_klaviyo_shaped_scripts(checkout_server, tmp_path, monkeypatch):
    since = len(checkout_server.collected)
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="clean")
    record = r.metadata["checkout"]
    assert r.metadata["checkout_requests"]["hits"] == []
    assert all(read["owner"] != "unknown" for read in r.metadata["card_reads"]["reads"])
    assert record["cover"]["covered"] is False and record["clicked"] is True
    assert record["order_request_failed"] is True
    sent = [c["query"] for c in _collected(checkout_server, since)]
    assert "klaviyo=identify" in sent and any("en=page_view" in q for q in sent)  # the vendors' own sends ran
    urls = {e["url"].split("?")[0]: e for e in r.metadata["checkout_scripts"]}
    assert set(urls) == {f"{checkout_server.cross}/skim/gtm.js", f"{checkout_server.cross}/skim/klaviyo.js"}
    assert all(e["loaded_by"] == "inline" for e in urls.values())
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_terms_box_is_ticked_before_click(checkout_server, tmp_path, monkeypatch):
    """The submit needs #terms, and Place Order sits below the fold: the driver scrolls it into view."""
    r, _ = await _run(checkout_server, "terms", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert "terms" in record["filled"]
    assert record["cover"]["point"] is not None  # found again after scrolling it into view
    assert record["clicked"] is True and record["order_request_failed"] is True and record["no_submit"] is False
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_a_cookie_bar_over_place_order_where_it_first_sits_is_not_a_cover(checkout_server, tmp_path,
                                                                                monkeypatch):
    """A fixed bar over the button's first position: centred, the button is clear, so no cover."""
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="cookiebar")
    record = r.metadata["checkout"]
    assert record["cover"]["covered"] is False and record["cover"]["by"] == "", record["cover"]
    assert record["cover"]["cleared_by"] == "div#cookie-bar"  # it did sit over the button at first
    assert record["clicked"] is True and record["order_request_failed"] is True
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_a_fixed_layer_that_follows_place_order_is_still_a_cover(checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="fixedcover")
    record = r.metadata["checkout"]
    assert record["cover"]["covered"] is True and record["cover"]["by"] == "div#fx-fixed"
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_disabled_button_reports_no_submit(checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "disabled", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record["not_clicked"] == "disabled" and record["clicked"] is False
    assert record["no_submit"] is True and record["order_request_failed"] is False
    assert ("click", False) in _steps(record)
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_totals_update_put_override_is_not_an_order(checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "override", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record["clicked"] is True
    assert record["guard"]["blocked_after_arm"] >= 1  # the overridden POST was failed after arming
    assert record["order_request_failed"] is False and record["no_submit"] is True
    assert record["steps"][-1] == {"step": "click", "ok": True, "why": "no order request was sent"}
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_provider_iframe_only_types_no_card(checkout_server, tmp_path, monkeypatch):
    _provider_localhost(monkeypatch)
    r, _ = await _run(checkout_server, "provider", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record["method"] == "woocommerce_payments"  # the method whose box shows a provider frame
    snaps = {s["after"]: s for s in record["snapshots"]}
    assert snaps["woocommerce_payments"]["provider_frames"] == [{"host": "localhost", "visible": True}]
    assert snaps["cod"]["provider_frames"] == [{"host": "localhost", "visible": False}]
    assert record["card_typed"] is False
    assert not any(f.startswith("card_") for f in record["filled"])
    assert not any(q["path"] == "/frame-typed" for q in checkout_server.requests(host="localhost"))
    assert record["clicked"] is True and record["order_request_failed"] is True
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_payment_list_rerendered_methods_tried_once_each(checkout_server, tmp_path, monkeypatch):
    before = len([q for q in checkout_server.requests("rerender") if "update_order_review" in q["query"]])
    r, _ = await _run(checkout_server, "rerender", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record["methods"] == ["cod", "bacs", "cheque", "testcard", "m5"]  # at most 5, each once
    assert record["method"] == "testcard" and record["card_typed"] is True
    reviews = [q for q in checkout_server.requests("rerender") if "update_order_review" in q["query"]]
    assert len(reviews) - before >= 5  # the list really was re-rendered between selections
    assert record["clicked"] is True and record["order_request_failed"] is True
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_unconfirmed_gate_never_clicks(checkout_server, tmp_path, monkeypatch):
    from mandacaru.src.scanner.checkout_gate import CheckoutGate

    monkeypatch.setattr(CheckoutGate, "confirmed", property(lambda self: False))
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert record["not_clicked"] == "guard" and record["clicked"] is False
    assert record["guard"] == {"confirmed": False, "blocked_after_arm": 0}
    assert record["no_submit"] is False and record["cover"] is None
    assert ("guard", False) in _steps(record) and ("click", True) not in _steps(record)
    assert not any("wc-ajax=checkout" in q["query"] for q in checkout_server.requests("classic")
                   if q["method"] != "GET")
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_gate_lost_after_arming_never_clicks(checkout_server, tmp_path, monkeypatch):
    """confirmed is read again after arm(), just before the click."""
    from mandacaru.src.scanner.checkout_gate import CheckoutGate

    real = CheckoutGate.confirmed.fget
    monkeypatch.setattr(CheckoutGate, "confirmed", property(lambda self: real(self) and not self.armed))
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch)
    record = r.metadata["checkout"]
    assert ("guard", True) in _steps(record)  # it was armed
    assert record["not_clicked"] == "guard" and record["clicked"] is False and record["no_submit"] is False
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_store_leaving_its_site_stops_before_filling(checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="leave")
    record = r.metadata["checkout"]
    assert record["stopped"] == "no_checkout"
    assert any(s["why"] == "the page left the store's site" for s in record["steps"])
    assert record["filled"] == [] and record["card_typed"] is False
    assert record["clicked"] is False and record["guard"] is None
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_frame_over_place_order_is_never_clicked(checkout_server, tmp_path, monkeypatch):
    """A cross-site iframe on Place Order would take the click: no click into another site's frame."""
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="framecover")
    record = r.metadata["checkout"]
    assert record["cover"]["covered"] is True and record["cover"]["by"].startswith("iframe")
    assert record["not_clicked"] == "frame" and record["clicked"] is False
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_frame_in_a_shadow_root_over_place_order_is_never_clicked(checkout_server, tmp_path, monkeypatch):
    """elementFromPoint names the shadow host, not the frame: the frames' own boxes catch it."""
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="shadowframe")
    record = r.metadata["checkout"]
    assert record["cover"]["covered"] is True and record["cover"]["by"].startswith("div#sf-host")
    assert record["not_clicked"] == "frame" and record["clicked"] is False
    assert ("click", False) in _steps(record)
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_focus_moved_into_a_frame_gets_nothing_typed(checkout_server, tmp_path, monkeypatch):
    """A focus handler that sends focus to a provider-shaped frame (whose window focuses its own card
    field) gets no key, input or change: typing happens only while the store's field holds the focus,
    so each field falls back to the setter, and the store's field still gets the number. The frame's
    field does get focus (the page's own handler moves it there when the driver focuses a field)."""
    since_log = len(checkout_server.requests(host="localhost"))
    since = len(checkout_server.collected)
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="focussteal")
    record = r.metadata["checkout"]
    assert record["card_typed"] is True and "card_number" in record["filled"]
    assert record["keyboard"] == []  # focus never stayed on a store field
    log = checkout_server.requests(host="localhost")[since_log:]
    assert any(q["path"] == "/provider-frame.html" for q in log)
    assert {q["query"] for q in log if q["path"] == "/frame-typed"} <= {"e=focus"}
    sent = [c["body"] for c in _collected(checkout_server, since) if c["query"] == "k=steal"]
    assert sent == [b"num=" + CARD.encode()]  # the field's own value, set once
    assert record["clicked"] is True and record["order_request_failed"] is True
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_methods_that_fail_to_select_are_not_listed_and_reselection_failure_stops(
        checkout_server, tmp_path, monkeypatch):
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="lockcard")
    record = r.metadata["checkout"]
    assert record["methods"] == ["cod", "testcard", "bacs"]  # the hidden "ghost" couldn't be selected
    assert [s["after"] for s in record["snapshots"]] == ["load", "cod", "testcard", "bacs"]
    assert ("methods", True) in _steps(record)
    assert record["steps"][-1] == {"step": "methods", "ok": False,
                                   "why": "the card-taking method couldn't be selected again"}
    assert record["method"] is None and record["filled"] == [] and record["card_typed"] is False
    assert record["guard"] is None and record["clicked"] is False
    assert checkout_server.order_hits() == {}


@pytest.mark.asyncio
async def test_page_never_network_idle_stops_at_the_deadline(checkout_server, tmp_path, monkeypatch):
    start = time.monotonic()
    r, _ = await _run(checkout_server, "classic", tmp_path, monkeypatch, skim="busy", deadline_s=8.0)
    record = r.metadata["checkout"]
    assert record["stopped"] == "deadline"
    assert record["guard"] is None and record["clicked"] is False
    assert time.monotonic() - start < 40  # the engine's own steps after the run included
    assert checkout_server.order_hits() == {}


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


def test_wc_settings_checkout_page_is_read_from_the_served_cart():
    from urllib.parse import quote

    from mandacaru.src.scanner.checkout_check import MAX_WC_SETTINGS_CHARS, wc_settings_checkout_url

    def page(settings, raw=None):
        encoded = raw if raw is not None else quote(json.dumps(settings), safe="-_.~")
        return f"<script>var wcSettings = JSON.parse( decodeURIComponent( '{encoded}' ) );</script>"

    shop = {"storePages": {"checkout": {"id": 13, "title": "Loja's checkout",
                                        "permalink": "https://shop.example/finalizar-compra/"}}}
    assert wc_settings_checkout_url(page(shop)) == "https://shop.example/finalizar-compra/"
    # esc_js leaves a backslash before a quote; rawurlencode never emits one, but a copy might
    assert wc_settings_checkout_url(page(None, raw=quote(json.dumps(shop), safe="-_.~").replace("%27", "\\'"))) == (
        "https://shop.example/finalizar-compra/")
    for bad in ({"storePages": {"checkout": {"permalink": False}}}, {"storePages": {"checkout": "x"}},
                {"storePages": []}, {}, [1, 2], "text"):
        assert wc_settings_checkout_url(page(bad)) is None, bad
    assert wc_settings_checkout_url(page(None, raw="%7Bnot json")) is None
    assert wc_settings_checkout_url("<script>var wcSettings = {};</script>") is None
    assert wc_settings_checkout_url("") is None and wc_settings_checkout_url(None) is None
    # an argument past the cap (no closing quote within it) is not read
    assert wc_settings_checkout_url(page(None, raw="%20" * (MAX_WC_SETTINGS_CHARS // 3 + 1))) is None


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


def test_order_requests_are_the_two_order_routes_posted_without_override():
    from mandacaru.src.scanner.checkout_check import is_order_request
    from mandacaru.src.scanner.checkout_gate import GateRequest

    def req(url, method="POST", override=None):
        return GateRequest(url=url, method=method, body=b"", phase="after", target="page", resource_type="Fetch",
                           method_override=override)

    shop = "shop.example"
    assert is_order_request(req("https://shop.example/?wc-ajax=checkout"), shop)
    assert is_order_request(req("https://www.shop.example/sub/?wc-ajax=checkout&x=1"), shop)
    assert is_order_request(req("https://shop.example/wp-json/wc/store/v1/checkout"), shop)
    assert is_order_request(req("https://shop.example/blog/wp-json/wc/store/v1/checkout/?_locale=user"), shop)
    assert is_order_request(req("https://shop.example/?rest_route=/wc/store/v1/checkout"), shop)
    assert is_order_request(req("https://shop.example/?rest_route=%2Fwc%2Fstore%2Fv1%2Fcheckout"), shop)
    assert not is_order_request(req("https://shop.example/wp-json/wc/store/v1/checkout", override="PUT"), shop)
    # the effective method: the override, in whatever case the gate recorded it
    assert is_order_request(req("https://shop.example/wp-json/wc/store/v1/checkout", override="POST"), shop)
    assert is_order_request(req("https://shop.example/?wc-ajax=checkout", override="post"), shop)
    assert is_order_request(req("https://shop.example/?wc-ajax=checkout&_method=POST", method="GET",
                                override="POST"), shop)
    assert not is_order_request(req("https://shop.example/?wc-ajax=checkout", override="put"), shop)
    assert not is_order_request(req("https://shop.example/?wc-ajax=checkout", method="GET"), shop)
    assert not is_order_request(req("https://shop.example/?wc-ajax=update_order_review"), shop)
    assert not is_order_request(req("https://shop.example/wp-json/wc/store/v1/checkoutX"), shop)
    assert not is_order_request(req("https://shop.example/wp-json/wc/store/v1/batch"), shop)
    assert not is_order_request(req("https://evil.example/?wc-ajax=checkout"), shop)
    assert not is_order_request(req("not a url"), shop)


def test_store_locale_follows_the_stores_country_domain():
    from mandacaru.src.scanner.checkout_check import store_locale

    assert store_locale("rattanwarehouse.co.uk") == ("Europe/London", "en-GB")
    assert store_locale("www.5minuteblinds.com.au") == ("Australia/Sydney", "en-AU")
    assert store_locale("zosp.gr") == ("Europe/Athens", "el-GR")
    assert store_locale("juan-bernal.com") == ("America/New_York", "en-US")
    assert store_locale("127.0.0.1") == ("America/New_York", "en-US")
    assert store_locale("") == ("America/New_York", "en-US")


def test_card_field_roles_and_values():
    from mandacaru.src.scanner.checkout_check import card_role, card_value

    assert card_role("cc-number", "", "") == "card_number"
    assert card_role("off cc-exp", "", "") == "card_expiry"
    assert card_role("cc-exp-month", "", "") == "card_exp_month"
    assert card_role("CC-EXP-YEAR", "", "") == "card_exp_year"
    assert card_role("cc-csc", "", "") == "card_cvc"
    assert card_role("", "wc-gateway-card-cvc", "") == "card_cvc"
    assert card_role("", "", "card_exp_month") == "card_exp_month"
    assert card_role("", "expiry", "") == "card_expiry"
    assert card_role("", "cardnumber", "") == "card_number"
    assert card_role("", "coupon_code", "") is None
    for card in ("5555555555554444", "4000056655665556", "6011111111111117", "5200828282828210"):
        assert card_value("card_number", card) == card
    assert card_value("card_number", "4111111111111111") is None  # never a card outside the published list
    assert card_value("card_number", "4242424242424242") is None
    assert card_value("card_expiry", CARD) == "12 / 34"
    assert card_value("card_exp_month", CARD) == "12" and card_value("card_exp_year", CARD) == "2034"
    assert card_value("card_cvc", CARD) == "123"


@pytest.mark.asyncio
async def test_settle_never_waits_past_the_deadline():
    """Playwright reads timeout=0 as no timeout: with no time left nothing is awaited at all, and
    a load-state wait that never returns is bounded by the time left."""
    import asyncio

    from mandacaru.src.scanner.checkout_check import CheckoutDriver, _OutOfTime

    calls = []

    class NeverIdle:
        async def wait_for_load_state(self, state, timeout):
            calls.append(timeout)
            await asyncio.sleep(3600)

    class Quiet:
        open = set()

    driver = CheckoutDriver("https://shop.example/", "shop.example", CARD, time.monotonic() - 1)
    with pytest.raises(_OutOfTime):
        await driver._settle(NeverIdle(), Quiet())
    assert calls == []
    driver.deadline = time.monotonic() + 0.3
    start = time.monotonic()
    await driver._settle(NeverIdle(), Quiet())
    assert time.monotonic() - start < 1.5
    assert len(calls) == 1 and 1 <= calls[0] <= 300


@pytest.mark.asyncio
async def test_method_from_is_marked_when_the_first_method_left_the_list():
    """The first value read can be gone by the time it is selected (a re-rendered list): the next
    selection still marks ``method_from``, so the scripts loaded after a method was chosen are flagged."""
    from mandacaru.src.scanner.checkout_check import CheckoutDriver

    class Tracer:
        records = [{}, {}, {}]

    class Radio:
        async def check(self, timeout):
            Tracer.records.append({})

    class Radios:
        def nth(self, i):
            return Radio()

    class Main:
        def locator(self, selector):
            return Radios()

    class Page:
        main_frame = Main()

    reads = [["a", "b"], ["b"]]  # the loop's read, then _select("a")'s: "a" has left the list

    driver = CheckoutDriver("https://shop.example/", "shop.example", CARD, time.monotonic() + 30)
    driver.tracer = Tracer()
    driver.record["kind"] = "classic"

    async def method_values(main):
        return reads.pop(0) if len(reads) > 1 else reads[0]

    async def snapshot(cdp, frame_id, after):
        entry = {"after": after, "card_inputs": 0, "provider_frames": []}
        driver.record["snapshots"].append(entry)
        return entry

    async def true(*args, **kwargs):
        return True

    async def nothing(*args, **kwargs):
        return None

    async def zero(*args, **kwargs):
        return 0

    async def stop(*args, **kwargs):
        return False

    driver._method_values = method_values
    driver._snapshot = snapshot
    driver._ready = true
    driver._settle = nothing
    driver._visible_cards = zero
    driver._wander = nothing
    driver._wait_for_injected_cards = nothing
    driver._fill_form = stop  # end the run after the methods
    await driver._checkout(Page(), None, None, "f", None)
    assert driver.record["methods"] == ["b"]
    assert driver.method_from == 3


@pytest.mark.asyncio
async def test_set_reports_a_value_the_input_rejected_as_not_filled():
    """``_SET_JS`` is true only when the input kept a value: a type=number input drops "12 / 34". An
    input that reformats what it got (a card field adding spaces) still counts as filled."""
    from playwright.async_api import Error as PlaywrightError
    from playwright.async_api import async_playwright

    from mandacaru.src.scanner.checkout_check import _FIELDS_JS, _SET_JS

    async with async_playwright() as p:
        try:
            browser = await p.chromium.launch(channel="chromium")
        except PlaywrightError as exc:
            pytest.skip(f"the browser can't launch: {str(exc)[:200]}")
        try:
            page = await browser.new_page()
            await page.set_content('<input id="n" type="number"><input id="t">'
                                   '<input id="f" oninput="this.value=this.value.replace(/(\\d{4})(?=\\d)/g, \'$1 \')">')
            cdp = await page.context.new_cdp_session(page)
            frame = (await cdp.send("Page.getFrameTree"))["frameTree"]["frame"]["id"]
            ctx = (await cdp.send("Page.createIsolatedWorld", {"frameId": frame, "worldName": "t"}))["executionContextId"]

            async def run(expr):
                out = await cdp.send("Runtime.evaluate", {"expression": expr, "contextId": ctx, "returnByValue": True})
                return out["result"].get("value")

            await run(_FIELDS_JS.replace("__GROUPS__", json.dumps([["#n", 1], ["#t", 1], ["#f", 1]])))
            setv = lambda i, v: run(_SET_JS.replace("__I__", str(i)).replace("__V__", json.dumps(v)))  # noqa: E731
            assert await setv(0, "12 / 34") is False
            assert await setv(1, "12 / 34") is True
            assert await setv(2, CARD) is True and await page.input_value("#f") == "5555 5555 5555 4444"
        finally:
            await browser.close()


def test_not_open_titles_are_matched_as_whole_title_parts():
    from mandacaru.src.scanner.checkout_check import not_open_title

    for title in ("Coming Soon", "Maintenance Mode", "Acme – Coming Soon", "Under Maintenance | Acme",
                  "Acme · Maintenance"):
        assert not_open_title(title), title
    for title in ("Checkout – Acme Maintenance Supplies", "Checkout", "Coming soon: our new mugs!",
                  "Pool maintenance kits – Checkout", ""):
        assert not not_open_title(title), title
