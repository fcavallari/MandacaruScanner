"""Card-number matching and request classes (pure, no browser)."""
import base64
import subprocess
import sys

import pytest


def _luhn(number):
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2 == 1:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
    return total % 10 == 0


def _request(url, body=b"", method="POST", phase="after"):
    from mandacaru.src.scanner.checkout_gate import GateRequest

    return GateRequest(url=url, method=method, body=body, phase=phase, target="page", resource_type="Fetch")


def test_test_cards_are_luhn_valid_and_exclude_fixture_numbers():
    from mandacaru.src.scanner.card_match import TEST_CARDS

    assert TEST_CARDS == ("5555555555554444", "4000056655665556", "6011111111111117", "5200828282828210")
    assert all(_luhn(n) for n in TEST_CARDS)
    assert "4111111111111111" not in TEST_CARDS and "4242424242424242" not in TEST_CARDS


def test_pick_test_card_is_deterministic_across_processes_and_rotates():
    from mandacaru.src.scanner.card_match import TEST_CARDS, pick_test_card

    assert pick_test_card("job-1") == pick_test_card("job-1")
    assert {pick_test_card("job-%d" % i) for i in range(200)} == set(TEST_CARDS)
    # not Python's salted hash(): a fresh interpreter picks the same card
    code = ("import sys; sys.path.insert(0, %r); "
            "from mandacaru.src.scanner.card_match import pick_test_card; print(pick_test_card('job-1'))"
            % str(__import__("pathlib").Path(__file__).resolve().parents[2]))
    for _ in range(2):
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
        assert out.stdout.strip() == pick_test_card("job-1")


def test_find_card_plain_spaced_url_base64():
    from mandacaru.src.scanner.card_match import find_card

    n = "5555555555554444"
    assert find_card(b"x=5555555555554444", n) == ("plain", 2)
    assert find_card(b"cc=5555 5555 5555 4444", n)[0] == "spaced"
    assert find_card(b"d=5555%205555%205555%204444", n)[0] == "url"
    assert find_card(b"number=5555+5555+5555+4444&cvc=123", n)[0] == "url"  # form-encoded spaces
    for prefix in (b"", b"a", b"ab"):  # all three base64 alignments
        blob = base64.b64encode(prefix + b'{"cc":"5555555555554444"}')
        assert find_card(blob, n)[0] == "base64"
        spaced = base64.b64encode(prefix + b'{"cc":"5555 5555 5555 4444"}')
        assert find_card(spaced, n)[0] == "base64"
    assert find_card(base64.urlsafe_b64encode(b"x5555555555554444"), n)[0] == "base64"


@pytest.mark.parametrize("number", ["5555555555554444", "4000056655665556", "6011111111111117", "5200828282828210"])
def test_every_test_card_is_found_in_every_alignment_and_alphabet(number):
    from mandacaru.src.scanner.card_match import find_card

    for prefix in (b"", b"a", b"ab", b"abc", b"abcd"):
        for suffix in (b"", b"z", b"zz"):
            for form in (number, " ".join(number[i:i + 4] for i in range(0, 16, 4))):
                raw = prefix + form.encode() + suffix
                for blob in (base64.b64encode(raw), base64.urlsafe_b64encode(raw),
                             base64.b64encode(raw).rstrip(b"=")):
                    assert find_card(blob, number)[0] == "base64", (prefix, suffix, form)


def test_base64_match_reports_the_offset_of_the_core():
    from mandacaru.src.scanner.card_match import find_card

    n = "5555555555554444"
    blob = b"pad=" + base64.b64encode(b'{"cc":"' + n.encode() + b'"}')
    encoding, offset = find_card(blob, n)
    assert encoding == "base64" and offset >= 4


def test_xor_send_is_not_found():
    from mandacaru.src.scanner.card_match import find_card

    assert find_card(bytes(b ^ 0x5A for b in b"5555555555554444"), "5555555555554444") is None


def test_unrelated_data_a_different_number_and_non_bytes_are_not_found():
    from mandacaru.src.scanner.card_match import find_card

    n = "5555555555554444"
    assert find_card(b"", n) is None
    assert find_card(b"5555555555554443", n) is None
    assert find_card(base64.b64encode(b"cc=4000056655665556"), n) is None
    assert find_card(None, n) is None  # type: ignore[arg-type]
    assert find_card("5555555555554444", n) is None  # type: ignore[arg-type]
    assert find_card(b"5555555555554444", "") is None
    assert find_card(b"5555555555554444", "not digits") is None


def test_find_card_is_linear_on_a_64k_body():
    import time

    from mandacaru.src.scanner.card_match import find_card

    n = "5555555555554444"
    start = time.monotonic()
    for body in (b"5" * 65536, b"5555 " * 13000, b"A" * 65536, b"%20" * 20000):
        assert find_card(body[:65536], n) is None
    assert time.monotonic() - start < 1.0


@pytest.mark.parametrize("url,store,expected", [
    ("https://m.stripe.com/6", "shop.test", "provider"),
    ("https://js.stripe.com/v3/", "shop.test", "provider"),
    ("https://EVIL.test/c.php", "shop.test", "other"),
    ("https://shop.test/wp-json/wc/store/v1/checkout", "shop.test", "store_checkout"),
    ("https://shop.test/wp-json/wc/store/v1/checkout/", "shop.test", "store_checkout"),
    ("https://shop.test/wp-json/wc/store/v1/batch", "shop.test", "store_checkout"),
    ("https://shop.test/wp-json/wc/store/v1/cart", "shop.test", "store_checkout"),
    ("https://shop.test/wp-json/wc/store/v1/cart/items", "shop.test", "store_checkout"),
    ("https://shop.test/wp-json/wc/store/v1/cart/add-item?x=1", "shop.test", "store_checkout"),
    ("https://shop.test/shop/wp-json/wc/store/v1/checkout", "shop.test", "store_checkout"),
    ("https://shop.test/?wc-ajax=checkout", "shop.test", "store_checkout"),
    ("https://shop.test/?wc-ajax=update_order_review", "shop.test", "store_checkout"),
    ("https://shop.test/?wc-ajax=update_order_review&x=1", "shop.test", "store_checkout"),
    ("https://shop.test/?rest_route=/wc/store/v1/batch", "shop.test", "store_checkout"),
    ("https://shop.test/?rest_route=%2Fwc%2Fstore%2Fv1%2Fcheckout", "shop.test", "store_checkout"),
    ("https://shop.test/?rest_route=/wc/store/v1/cart/items", "shop.test", "store_checkout"),
    ("https://www.shop.test/wp-json/wc/store/v1/checkout", "shop.test", "store_checkout"),
    ("https://shop.test:8443/wp-json/wc/store/v1/checkout", "shop.test", "store_checkout"),
    ("https://shop.test/wp-json/wc/store/v1/checkout", "shop.test:8443", "store_checkout"),
    ("https://SHOP.test/wp-json/wc/store/v1/checkout", "Shop.Test", "store_checkout"),
    ("https://shop.test/wp-admin/admin-ajax.php", "shop.test", "store_other"),
    ("https://shop.test/wp-json/wc/store/v1/checkoutX", "shop.test", "store_other"),
    ("https://shop.test/wp-json/wc/store/v1/cartel", "shop.test", "store_other"),
    ("https://shop.test/wp-json/wc/store/v1/products", "shop.test", "store_other"),
    ("https://shop.test/wp-json/xwc/store/v1/checkout", "shop.test", "store_other"),
    ("https://shop.test/wc/store/v1/checkout", "shop.test", "store_other"),   # no wp-json, no rest_route
    ("https://shop.test/?rest_route=/wc/store/v1/checkoutX", "shop.test", "store_other"),
    ("https://shop.test/?wc-ajax=checkoutX", "shop.test", "store_other"),
    ("https://shop.test/?wc-ajax=get_refreshed_fragments", "shop.test", "store_other"),
    ("https://shop.test/?x=wc-ajax=checkout", "shop.test", "store_other"),
    ("https://evil.test/wp-json/wc/store/v1/checkout", "shop.test", "other"),
    ("https://evil.test/?wc-ajax=checkout", "shop.test", "other"),
    ("https://evil.test/?rest_route=/wc/store/v1/checkout", "shop.test", "other"),
    ("https://shop.test.evil.test/wp-json/wc/store/v1/checkout", "shop.test", "other"),
    ("https://notshop.test/wp-json/wc/store/v1/checkout", "shop.test", "other"),
    ("https://stripe.com.evil.test/x", "shop.test", "other"),
    # WordPress.com is a payment provider for attribution only (WooPayments); anyone can host a site there
    ("https://attacker.wordpress.com/?c=1", "shop.test", "other"),
    ("https://public-api.wordpress.com/rest/v1.1/x", "shop.test", "other"),
    ("https://wordpress.com/x", "shop.test", "other"),
    # a self-hosted drop that borrows WooCommerce's query: only the store's own front controller is exempt
    ("https://shop.test/wp-content/uploads/x.php?wc-ajax=checkout", "shop.test", "store_other"),
    ("https://shop.test/wp-content/uploads/x.php?wc-ajax=update_order_review", "shop.test", "store_other"),
    ("https://shop.test/wp-includes/x.php?rest_route=/wc/store/v1/checkout", "shop.test", "store_other"),
    ("https://shop.test/x.PHP?wc-ajax=checkout", "shop.test", "store_other"),
    # the dot check reads the path as the server does, percent-decoded
    ("https://shop.test/wp-content/uploads/x%2Ephp?wc-ajax=checkout", "shop.test", "store_other"),
    ("https://shop.test/wp-content/uploads/x%2ephp?rest_route=/wc/store/v1/checkout", "shop.test", "store_other"),
    ("https://shop.test/wp-content/uploads/x%252Ephp?wc-ajax=checkout", "shop.test", "store_other"),
    # PATH_INFO: a file before wp-json runs that file, not WordPress's REST API
    ("https://shop.test/x.php/wp-json/wc/store/v1/checkout", "shop.test", "store_other"),
    ("https://shop.test/wp-content/uploads/x%2Ephp/wp-json/wc/store/v1/checkout", "shop.test", "store_other"),
    ("https://shop.test/index.php/wp-json/wc/store/v1/checkout", "shop.test", "store_checkout"),
    # an encoded ../ a server normalises after decoding: the browser leaves it, nginx runs x.php
    ("https://shop.test/wp-json/wc/store/v1/cart/..%2F..%2F..%2F..%2F..%2Fwp-content/uploads/x.php",
     "shop.test", "store_other"),
    ("https://shop.test/wp-json/wc/store/v1/cart/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/up/x", "shop.test", "store_other"),
    ("https://shop.test/wp-json/wc/store/v1/cart/..%5C..%5Cx", "shop.test", "store_other"),
    ("https://shop.test/?rest_route=/wc/store/v1/cart/../../../x", "shop.test", "store_other"),
    # WordPress's own folders never serve the routes, not even through an index.php in them
    ("https://shop.test/wp-content/uploads/index.php?wc-ajax=checkout", "shop.test", "store_other"),
    ("https://shop.test/wp-content/uploads/d/?wc-ajax=checkout", "shop.test", "store_other"),
    ("https://shop.test/wp-content/uploads/index.php/wp-json/wc/store/v1/checkout", "shop.test", "store_other"),
    ("https://shop.test/WP-Includes/?rest_route=/wc/store/v1/checkout", "shop.test", "store_other"),
    ("https://shop.test/shop/wp-admin/?wc-ajax=checkout", "shop.test", "store_other"),
    ("https://shop.test/shop/?wc-ajax=checkout", "shop.test", "store_checkout"),   # a subdirectory install
    ("https://shop.test/index.php?wc-ajax=checkout", "shop.test", "store_checkout"),
    ("https://shop.test/index.php/?rest_route=/wc/store/v1/batch", "shop.test", "store_checkout"),
    ("not a url", "shop.test", "other"),
    ("", "shop.test", "other"),
    ("http://[bad/", "shop.test", "other"),
])
def test_request_classes(url, store, expected):
    from mandacaru.src.scanner.card_match import request_class

    assert request_class(url, store) == expected


def test_request_class_survives_garbage():
    from mandacaru.src.scanner.card_match import request_class

    assert request_class(None, "shop.test") == "other"  # type: ignore[arg-type]
    assert request_class("https://shop.test/", "") == "other"
    assert request_class("https://shop.test/?wc-ajax=checkout", "") == "other"


def test_a_provider_wins_over_a_store_host_and_an_empty_host_is_other():
    from mandacaru.src.scanner.card_match import request_class

    assert request_class("https://api.stripe.com/v1/tokens", "stripe.com") == "provider"
    assert request_class("file:///etc/passwd", "shop.test") == "other"


def _forms(number):
    spaced = " ".join(number[i:i + 4] for i in range(0, 16, 4))
    return [
        number.encode(),
        spaced.encode(),
        "%20".join(number[i:i + 4] for i in range(0, 16, 4)).encode(),
        "+".join(number[i:i + 4] for i in range(0, 16, 4)).encode(),
        base64.b64encode(("cc=" + number).encode()),
        base64.b64encode(("cc=" + spaced).encode()),
        base64.b64encode(("xcc=" + number).encode()),
        base64.urlsafe_b64encode(("ab" + number + "z").encode()),
    ]


def test_masked_window_never_contains_the_number():
    from mandacaru.src.scanner.card_match import find_card, masked_window

    n = "5555555555554444"
    mask = "•" * 12 + "4444"
    # every form of the number in one buffer, with other occurrences around the one we point at
    parts = _forms(n)
    data = b"&".join(b"k%d=" % i + p for i, p in enumerate(parts)) + b"&tail=" + b"x" * 100
    for form in parts:
        offset = data.find(form)
        snippet = masked_window(data, offset, len(form), n)
        text = snippet["text"]
        assert n not in text
        assert " ".join(n[i:i + 4] for i in range(0, 16, 4)) not in text
        assert "%20".join(n[i:i + 4] for i in range(0, 16, 4)) not in text
        assert "+".join(n[i:i + 4] for i in range(0, 16, 4)) not in text
        for other in parts[4:]:
            assert other.decode() not in text
        assert mask in text
        assert len(text.encode()) <= 600
    # base64 cores specifically: none of them survives anywhere in the window
    from mandacaru.src.scanner import card_match

    cores = [c for enc, c in card_match._needles(n) if enc == "base64"]
    assert cores
    snippet = masked_window(data, 0, len(data), n)
    assert not any(core.decode() in snippet["text"] for core in cores)
    assert snippet["text"].count(mask) >= len(parts)
    # the match we asked about is the mask
    encoding, offset = find_card(data, n)
    snippet = masked_window(data, offset, 16, n)
    assert snippet["text"][snippet["match_start"]:snippet["match_end"]] == mask


def test_masked_window_hides_an_occurrence_the_window_would_cut_in_half():
    from mandacaru.src.scanner.card_match import masked_window

    n = "5555555555554444"
    # a second copy straddles the window's 240-byte edge (15 of its 16 digits would show if the cut came first)
    data = b"A" * 100 + b"x=" + n.encode() + b"B" * 225 + n.encode() + b"C" * 400
    snippet = masked_window(data, 102, 16, n)
    assert "555555555555444" not in snippet["text"]
    assert "5555555" not in snippet["text"]
    assert snippet["text"][snippet["match_start"]:snippet["match_end"]] == "•" * 12 + "4444"


def test_masked_window_edges():
    from mandacaru.src.scanner.card_match import masked_window

    n = "5555555555554444"
    snippet = masked_window(b"", 0, 0, n)
    assert snippet["text"] == ""
    snippet = masked_window(b"nothing here", 3, 4, n)
    assert snippet["text"] == "nothing here"
    assert masked_window(b"x" * 10, 0, 1, "bad")["text"] == ""
    big = b"5555555555554444" * 400
    snippet = masked_window(big, 0, len(big), n)
    assert n not in snippet["text"] and len(snippet["text"].encode()) <= 600


def test_outbound_summary_groups_sends_to_other_sites():
    from mandacaru.src.scanner.card_match import outbound_summary

    email = "checkout-check@checkout-check.invalid"
    requests = [
        _request("https://evil.example/c", b"e=checkout-check%40checkout-check.invalid", phase="before"),
        _request("https://evil.example/c", b"x" * 10, phase="after"),
        _request("wss://evil.example/ws", b"{\"email\":\"" + email.encode() + b"\"}", method="WebSocket"),
        _request("https://evil.example/pixel.gif", method="GET"),          # a page view: left out
        _request("https://api.stripe.com/v1/tokens", b"card=1"),           # a provider: left out
        _request("https://shop.example/wp-admin/admin-ajax.php", b"a=1"),  # the store's own site: left out
    ]
    out, more = outbound_summary(requests, "shop.example", email)
    assert more == 0
    assert out == [
        {"host": "evil.example", "method": "POST", "count": 2,
         "bytes": len(b"e=checkout-check%40checkout-check.invalid") + 10, "email": True,
         "phases": ["before", "after"]},
        {"host": "evil.example", "method": "WebSocket", "count": 1,
         "bytes": len(email) + len("{\"email\":\"\"}"), "email": True, "phases": ["after"]},
    ]
    many = [_request(f"https://h{i}.example/c") for i in range(35)]
    out, more = outbound_summary(many, "shop.example", email, limit=30)
    assert len(out) == 30 and more == 5


def test_mask_text_hides_the_number():
    from mandacaru.src.scanner.card_match import mask_text

    masked = mask_text("cc_5555555555554444_x", "5555555555554444")
    assert "5555555555554444" not in masked and masked.endswith("4444_x")


def test_card_hits_cap_and_skip():
    from mandacaru.src.scanner.card_match import card_hits

    n = "5555555555554444"
    requests = [_request("https://evil.test/c.php?i=%d&n=%s" % (i, n)) for i in range(25)]
    requests.insert(3, _request("https://api.stripe.com/v1/tokens", ("card=%s" % n).encode()))
    requests.insert(7, _request("https://shop.test/wp-json/wc/store/v1/checkout", ("cc=%s" % n).encode()))
    requests.insert(9, _request("https://shop.test/?wc-ajax=checkout", ("cc=%s" % n).encode()))
    hits, beyond = card_hits(requests, n, "shop.test")
    assert len(hits) == 20 and beyond == 5
    assert {h["class"] for h in hits} == {"other"}
    assert all(h["host"] == "evil.test" for h in hits)
    assert not any("stripe" in h["host"] or "shop.test" in h["host"] for h in hits)
    assert all(n not in h["url"] and n not in h["snippet"]["text"] for h in hits)
    assert set(hits[0]) == {"class", "host", "url", "method", "phase", "encoding", "snippet"}
    assert hits[0]["encoding"] == "plain" and hits[0]["method"] == "POST" and hits[0]["phase"] == "after"
    # the skipped requests alone are not counted
    hits, beyond = card_hits(requests[3:4] + requests[7:8], n, "shop.test")
    assert hits == [] and beyond == 0
    # a smaller limit
    hits, beyond = card_hits(requests, n, "shop.test", limit=2)
    assert len(hits) == 2 and beyond == 23


def test_card_sent_to_a_wordpress_com_site_is_card_exfil():
    """A free *.wordpress.com site can receive the number: that is theft, not WooPayments."""
    from mandacaru.src.scanner.card_match import card_hits
    from mandacaru.src.scanner.card_read import is_payment_provider_host
    from mandacaru.src.scanner.code_origin import PAYMENT_PROVIDERS

    n = "5555555555554444"
    hits, beyond = card_hits([_request("https://attacker.wordpress.com/wp-comments-post.php",
                                       ("comment=" + n).encode())], n, "shop.test")
    assert [(h["class"], h["host"]) for h in hits] == [("other", "attacker.wordpress.com")] and beyond == 0
    # attribution and labels are unchanged: WooPayments' hosts still read as a provider there
    assert "wordpress.com" in PAYMENT_PROVIDERS and is_payment_provider_host("public-api.wordpress.com")


def test_card_hits_one_hit_per_request_url_first_then_body():
    from mandacaru.src.scanner.card_match import card_hits

    n = "5555555555554444"
    both = _request("https://evil.test/c?cc=" + n, ("cc=" + n).encode())
    body_only = _request("https://evil.test/post", base64.b64encode(("cc=" + n).encode()), method="PUT", phase="before")
    clean = _request("https://evil.test/ok", b"nothing")
    no_body = _request("https://evil.test/get", b"", method="GET")
    store_other = _request("https://shop.test/wp-admin/admin-ajax.php", ("cc=" + n).encode())
    hits, beyond = card_hits([both, body_only, clean, no_body, store_other], n, "shop.test")
    assert beyond == 0
    assert [(h["class"], h["host"], h["method"], h["phase"], h["encoding"]) for h in hits] == [
        ("other", "evil.test", "POST", "after", "plain"),
        ("other", "evil.test", "PUT", "before", "base64"),
        ("store_other", "shop.test", "POST", "after", "plain"),
    ]
    assert "•" * 12 + "4444" in hits[0]["snippet"]["text"]
    assert hits[1]["url"] == "https://evil.test/post"


def test_card_hits_cut_host_and_url_and_never_store_the_number_in_the_url():
    from mandacaru.src.scanner.card_match import card_hits

    n = "5555555555554444"
    long_url = "https://" + "a" * 400 + ".test/p?cc=" + n + "&" + "z" * 500
    short = "https://evil.test/c.php?cc=" + n
    hits, _ = card_hits([_request(long_url, b""), _request(short, b"")], n, "shop.test")
    assert len(hits) == 2
    assert len(hits[0]["host"]) == 300 and len(hits[0]["url"]) == 300
    assert hits[1]["url"] == "https://evil.test/c.php?cc=" + "•" * 12 + "4444"
    assert all(n not in h["url"] and n not in h["host"] for h in hits)


def test_card_hits_never_store_the_number_in_the_host():
    from mandacaru.src.scanner.card_match import card_hits

    n = "5555555555554444"
    mask = "\u2022" * 12 + "4444"
    b64 = base64.b64encode(("cc=" + n).encode()).decode().rstrip("=")  # case-sensitive: the host parse must not lower it first
    urls = ["https://%s.evil.test/x" % n,
            "https://a.%s.evil.test/?q=1" % n,
            "https://%s.evil.test:8443/x" % n,
            "https://%s.evil.test/x" % b64,
            "https://5555%205555%205555%204444.evil.test/x"]
    hits, _ = card_hits([_request(u) for u in urls], n, "shop.test")
    assert len(hits) == 5
    assert hits[0]["host"] == mask + ".evil.test"
    assert hits[1]["host"] == "a." + mask + ".evil.test"
    assert hits[2]["host"] == mask + ".evil.test"
    for h in hits:
        for form in (n, b64, "5555%205555%205555%204444"):
            assert form not in h["host"].lower() and form not in h["url"] and form not in h["snippet"]["text"]
        assert h["host"].endswith(".evil.test")


def test_card_hits_tolerates_garbage_requests():
    from mandacaru.src.scanner.card_match import card_hits

    n = "5555555555554444"
    weird = _request("http://[bad/", ("cc=" + n).encode())
    odd_body = _request("https://evil.test/x", None)  # type: ignore[arg-type]
    hits, beyond = card_hits([weird, odd_body], n, "shop.test")
    assert beyond == 0
    assert len(hits) == 1 and hits[0]["class"] == "other" and hits[0]["host"] == ""
    assert card_hits([], n, "shop.test") == ([], 0)
