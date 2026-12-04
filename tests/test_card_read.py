"""card_read: whose code read a filled card number (offline: the summary and the binding handler)."""

STORE = "https://shop.example"
PAGE = STORE + "/checkout/"
SKIMMER = "Error\n    at https://evil.example/s.js:1:200\n    at https://shop.example/wp-includes/js/jquery/jquery.min.js:2:1"
STORE_STACK = "Error\n    at https://shop.example/wp-includes/js/jquery/jquery.min.js:2:1000\n" \
              "    at https://shop.example/wp-content/plugins/woocommerce/assets/js/frontend/checkout.min.js:1:50"
VENDOR_STACK = "Error\n    at https://static.hotjar.com/c/hotjar-1.js:1:99\n    at https://shop.example/js/app.js:3:4"
SERVED = b"<html><head><meta charset='utf-8'></head><body><script>var a = 1;</script></body></html>"


def _summary(events, **kw):
    from mandacaru.src.scanner.card_read import summarize_reads

    args = dict(served=SERVED, parsed={}, charset="UTF-8")
    args.update(kw)
    return summarize_reads(events, "shop.example", PAGE, args["served"], args["parsed"], args["charset"],
                           **{k: v for k, v in kw.items() if k == "dropped"})


def test_summarize_reads_unknown_owner_is_kept():
    out = _summary([{"via": "value", "stack": SKIMMER, "count": 3}, {"via": "value", "stack": SKIMMER}])
    assert out["unverifiable"] is None and out["dropped"] == 0
    [read] = out["reads"]  # an identical stack is counted, not kept twice
    assert (read["via"], read["owner"], read["vendors"], read["verified"]) == ("value", "unknown", [], True)
    assert read["first_unknown"] == "https://evil.example/s.js"
    assert read["frames"] == ["https://evil.example/s.js", "https://shop.example/wp-includes/js/jquery/jquery.min.js"]
    assert read["count"] == 4
    # the same stack read another way is another read
    out = _summary([{"via": "value", "stack": SKIMMER}, {"via": "formdata", "stack": SKIMMER}])
    assert [r["via"] for r in out["reads"]] == ["value", "formdata"]


def test_summarize_reads_store_owner_and_vendor():
    out = _summary([{"via": "value", "stack": STORE_STACK}, {"via": "listener", "stack": VENDOR_STACK}])
    store, vendor = out["reads"]
    assert (store["owner"], store["verified"], store["first_unknown"]) == ("store", True, "")
    assert (vendor["via"], vendor["owner"], vendor["vendors"]) == ("listener", "vendor", ["Hotjar"])


def test_summarize_reads_judges_page_url_frames_like_card_watch():
    """A frame at the page URL is unknown without the served block's hash; without a parse record it
    is unverified (the scanner's failure), exactly as card_watch.summarize says."""
    stack = f"Error\n    at {PAGE}:3:10 sha256={'a' * 64}"
    [read] = _summary([{"via": "value", "stack": stack}])["reads"]
    assert (read["owner"], read["verified"]) == ("unknown", True)
    out = _summary([{"via": "value", "stack": stack}], parsed=None)
    assert out["unverifiable"] == "parse_record" and out["reads"][0]["verified"] is False
    out = _summary([{"via": "value", "stack": stack}], served=None)
    assert out["unverifiable"] == "served_html" and out["reads"][0]["verified"] is False
    out = _summary([{"via": "value", "stack": stack, "no_hash": True}])
    assert out["unverifiable"] == "script_hash" and out["reads"][0]["verified"] is False
    # an empty stack is unknown and always verified
    [read] = _summary([{"via": "value", "stack": ""}], parsed=None)["reads"]
    assert (read["owner"], read["verified"]) == ("unknown", True)


def test_summarize_reads_keeps_twenty_and_counts_the_rest():
    events = [{"via": "value", "stack": f"Error\n    at https://evil{i}.example/s.js:1:1"} for i in range(25)]
    out = _summary(events, dropped=7)
    assert len(out["reads"]) == 20 and out["dropped"] == 12


def test_binding_handler_validates_and_counts_repeats():
    from mandacaru.src.scanner.card_read import MAX_EVENTS, CardReadWatcher

    class Page:
        main_frame = object()

    page = Page()
    main = {"page": page, "frame": page.main_frame}
    w = CardReadWatcher()
    w._on_page_event(main, {"via": "value", "stack": SKIMMER})
    w._on_page_event(main, {"via": "value", "stack": SKIMMER})
    assert w.events == [{"via": "value", "stack": SKIMMER, "cut": False, "no_hash": False, "count": 2}]
    w._on_page_event({"page": page, "frame": object()}, {"via": "value", "stack": "x"})  # a subframe
    for junk in (None, [], {"via": "appendChild", "stack": ""}, {"via": "value", "stack": 5, "extra": "5555"}):
        w._on_page_event(main, junk)
    assert [e["stack"] for e in w.events] == [SKIMMER, ""]
    assert all(set(e) == {"via", "stack", "cut", "no_hash", "count"} for e in w.events)
    w._on_page_event(main, {"via": "value", "over": 1000})
    w._on_page_event(main, {"via": "value", "over": 10 ** 9})  # out of range: ignored
    assert w.dropped == 1000
    for i in range(MAX_EVENTS + 3):
        w._on_page_event(main, {"via": "listener", "stack": f"Error\n    at https://e{i}.example/a.js:1:1"})
    assert len(w.events) == MAX_EVENTS and w.dropped == 1000 + 5
    w._on_page_event("not a dict", {"via": "value", "stack": ""})  # never raises


def test_provider_hosts_are_judged_by_code_origin():
    from mandacaru.src.scanner.card_read import is_payment_provider_host

    for host in ("js.stripe.com", "m.stripe.network", "www.paypal.com", "pay.wordpress.com"):
        assert is_payment_provider_host(host), host
    for host in ("evil.example", "stripe.com.evil.example", "", "x" * 400, "127.0.0.1", "c0.wp.com"):
        assert not is_payment_provider_host(host), host
