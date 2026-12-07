"""WooCommerce detection and checkout-page choice (pure, no browser)."""
import time

import pytest


@pytest.mark.parametrize("html", [
    "<script src='/wp-content/plugins/woocommerce/assets/js/frontend/add-to-cart.min.js'></script>",
    "<script>var woocommerce_params = {\"ajax_url\":\"/wp-admin/admin-ajax.php\"};</script>",
    "<script>var wc_add_to_cart_params = {};</script>",
    "<div class='wc-block-components-sidebar-layout'></div>",
    "<body class=\"home page-template woocommerce-js\">",
    "<body class='woocommerce'>",
    "<body class=\"x   WooCommerce-page y\">",
], ids=["plugin-path", "woocommerce_params", "wc_add_to_cart_params", "wc-block", "woocommerce-js", "single-quoted", "mixed-case"])
def test_each_marker_is_detected(html):
    from mandacaru.src.scanner.woo import looks_like_woocommerce

    assert looks_like_woocommerce("<html><head></head>" + html + "</html>") is True


def test_a_blog_with_a_checkout_link_and_no_marker_is_not_woocommerce():
    from mandacaru.src.scanner.woo import looks_like_woocommerce

    html = ("<html><body class='home blog'><a href='/checkout/'>Checkout</a>"
            "<p>We talk about woocommerce plugins here, in plain text.</p>"
            "<a href='/tag/woocommerce/'>tag</a></body></html>")
    assert looks_like_woocommerce(html) is False
    assert looks_like_woocommerce("") is False
    assert looks_like_woocommerce(None) is False  # type: ignore[arg-type]


def test_only_the_first_two_million_characters_are_read():
    from mandacaru.src.scanner.woo import looks_like_woocommerce

    marker = "<body class='woocommerce'>"
    assert looks_like_woocommerce("x" * 1_999_000 + marker) is True
    assert looks_like_woocommerce("x" * 2_000_000 + marker) is False


@pytest.mark.parametrize("html", [
    "class=\"" * 300_000,
    "class='" + "a " * 600_000,
    "class=" + " " * 1_900_000 + "\"woocommerce",
    "<div class=\"" + "a" * 1_990_000,
], ids=["quote-flood", "unterminated-single", "spaces-then-value", "unterminated-double"])
def test_adversarial_input_stays_fast(html):
    from mandacaru.src.scanner.woo import looks_like_woocommerce

    started = time.monotonic()
    looks_like_woocommerce(html)
    assert time.monotonic() - started < 1.0


def test_checkout_url_prefers_a_linked_checkout_wherever_it_lives():
    from mandacaru.src.scanner.woo import checkout_url

    links = ["https://shop.com/about/", "https://shop.com/kassa/checkout/?x=1#top", "https://shop.com/checkout/"]
    assert checkout_url(links, "shop.com", "https://shop.com/") == "https://shop.com/kassa/checkout/"


def test_checkout_url_ignores_other_hosts_and_non_final_segments():
    from mandacaru.src.scanner.woo import checkout_url

    links = ["https://evil.example/checkout/", "https://shop.com/checkout/order-pay/12/",
             "https://shop.com/checkouts/", "javascript:void(0)", "https://[bad/checkout/"]
    assert checkout_url(links, "shop.com", "https://shop.com/") == "https://shop.com/checkout/"
    assert checkout_url(links, "shop.com", "http://127.0.0.1:8000/") == "http://127.0.0.1:8000/checkout/"
    assert checkout_url([], "shop.com", "https://shop.com/") == "https://shop.com/checkout/"


def test_checkout_url_takes_the_www_twin_as_on_site_and_a_slashless_path():
    from mandacaru.src.scanner.woo import checkout_url

    assert checkout_url(["https://www.shop.com/checkout"], "shop.com", "https://shop.com/") == "https://shop.com/checkout"


def test_version_from_generator_tag():
    from mandacaru.src.scanner.woo import woocommerce_version

    found = woocommerce_version('<meta name="generator" content="WooCommerce 10.8.2" />')
    assert found == {"version": "10.8.2", "parts": [10, 8, 2], "source": "generator"}


def test_version_from_core_asset_only_not_extensions():
    from mandacaru.src.scanner.woo import woocommerce_version

    html = ('<script src="/wp-content/plugins/woocommerce/assets/js/frontend/cart.min.js?ver=10.9.0"></script>'
            '<script src="/wp-content/plugins/woocommerce-gateway-stripe/x.js?ver=9.1.0"></script>')
    assert woocommerce_version(html) == {"version": "10.9.0", "parts": [10, 9, 0], "source": "asset"}
    only_extension = '<script src="/wp-content/plugins/woocommerce-gateway-stripe/x.js?ver=9.1.0"></script>'
    assert woocommerce_version(only_extension) is None


def test_generator_wins_over_assets_and_lowest_reading_wins_within_a_source():
    from mandacaru.src.scanner.woo import woocommerce_version

    asset = '<script src="/wp-content/plugins/woocommerce/assets/js/a.js?ver={}"></script>'
    generator = '<meta name="generator" content="WooCommerce {}" />'
    # A generator tag beats a core asset of another version, in either order.
    page = generator.format("10.8.2") + asset.format("9.0.0")
    assert woocommerce_version(page) == {"version": "10.8.2", "parts": [10, 8, 2], "source": "generator"}
    assert woocommerce_version(asset.format("9.0.0") + generator.format("10.8.2"))["source"] == "generator"
    # Two core assets: the lowest reading wins, wherever it sits.
    assert woocommerce_version(asset.format("10.9.0") + asset.format("10.7.1") + asset.format("10.8.0")) == {
        "version": "10.7.1", "parts": [10, 7, 1], "source": "asset"}
    # Two generator tags: the lowest wins (a numeric comparison, not a string one).
    assert woocommerce_version(generator.format("10.10.0") + generator.format("10.9.1")) == {
        "version": "10.9.1", "parts": [10, 9, 1], "source": "generator"}


def test_two_part_version_has_three_parts():
    from mandacaru.src.scanner.woo import woocommerce_version

    found = woocommerce_version('<meta name="generator" content="WooCommerce 10.8" />')
    assert found["parts"] == [10, 8, 0]
    assert found["version"] == "10.8"


@pytest.mark.parametrize("html", [
    "",
    "<html>nothing here</html>",
    '<meta name="generator" content="WordPress 6.8" />',
    '<meta name="generator" content="WooCommerce" />',
    '<meta name="generator" content="WooCommerce 10" />',
    '<meta name="generator" content="WooCommerce 10.8.2.1" />',
    '<meta name="generator" content="WooCommerce 100000.8.2" />',
    "<p>WooCommerce 10.8.2 is out</p>",
    '<script src="/wp-content/plugins/woocommerce/assets/js/a.js?ver=wc-10.8.2"></script>',
    '<script src="/wp-content/plugins/woocommerce/assets/js/a.js"></script>',
    '<script src="/themes/x/woocommerce/a.js?ver=10.8.2"></script>',
    # a bundled library carries its own version, with the Woo version after "-wc."
    '<script src="/wp-content/plugins/woocommerce/assets/js/jquery-blockui/jquery.blockUI.min.js?ver=2.7.0-wc.10.8.2"></script>',
], ids=["empty", "none", "wordpress", "no-number", "one-part", "four-parts", "huge", "prose", "wc-prefix",
        "no-ver", "theme-dir", "bundled-library"])
def test_no_version_read(html):
    from mandacaru.src.scanner.woo import woocommerce_version

    assert woocommerce_version(html) is None


def test_version_reads_a_url_with_entity_encoded_query():
    from mandacaru.src.scanner.woo import woocommerce_version

    html = '<link href="/wp-content/plugins/woocommerce/assets/css/a.css?foo=1&#038;ver=10.8.1" />'
    assert woocommerce_version(html)["parts"] == [10, 8, 1]
    html = '<link href="/wp-content/plugins/woocommerce/assets/css/a.css?foo=1&amp;ver=10.8.1" />'
    assert woocommerce_version(html)["parts"] == [10, 8, 1]


def test_version_of_non_text_is_none():
    from mandacaru.src.scanner.woo import woocommerce_version

    assert woocommerce_version(None) is None
    assert woocommerce_version(b'<meta name="generator" content="WooCommerce 10.8.2" />') is None  # type: ignore[arg-type]


def test_version_ignores_text_past_the_cap():
    from mandacaru.src.scanner.woo import MAX_CHARS, woocommerce_version

    html = " " * MAX_CHARS + '<meta name="generator" content="WooCommerce 10.8.2" />'
    assert woocommerce_version(html) is None


@pytest.mark.parametrize("html", [
    "/plugins/woocommerce/" * 100_000,
    "/plugins/woocommerce/" + "a" * 1_900_000,
    "/plugins/woocommerce/a?" * 90_000,
    'content="WooCommerce ' * 100_000,
    'content' + " " * 1_900_000 + '="WooCommerce 1.2',
    'content="WooCommerce ' + "1" * 1_900_000,
    'content="WooCommerce 1.' + "1" * 1_900_000,
], ids=["repeated-path", "long-path", "repeated-query", "repeated-generator", "spaces", "digits", "digits-after-dot"])
def test_version_adversarial_input_stays_fast(html):
    from mandacaru.src.scanner.woo import woocommerce_version

    started = time.monotonic()
    woocommerce_version(html)
    assert time.monotonic() - started < 1.0


def test_version_gate():
    from mandacaru.src.scanner.woo import MIN_CHECKOUT_VERSION, version_allows_checkout

    assert MIN_CHECKOUT_VERSION == (10, 8, 0)
    assert version_allows_checkout({"parts": [10, 8, 0]}) == (True, None)
    assert version_allows_checkout({"parts": [10, 10, 0]}) == (True, None)
    assert version_allows_checkout({"parts": [11, 0, 0]}) == (True, None)
    assert version_allows_checkout({"parts": [10, 7, 9]}) == (False, "old_version")
    assert version_allows_checkout({"parts": [9, 99, 99]}) == (False, "old_version")
    assert version_allows_checkout(None) == (False, "no_version")
    assert version_allows_checkout({}) == (False, "no_version")
    assert version_allows_checkout({"parts": "10.8.0"}) == (False, "no_version")  # type: ignore[dict-item]


def test_products_query_and_pick_skip_sold_out():
    from mandacaru.src.scanner.woo import pick_product, products_query_url

    assert products_query_url("https://s.test/") == ("https://s.test/wp-json/wc/store/v1/products"
        "?type=simple&stock_status=instock&orderby=price&order=asc")
    assert products_query_url("https://s.test/shop/").startswith("https://s.test/shop/wp-json/wc/store/v1/products?")
    items = [{"id": 1, "name": "A", "is_in_stock": False, "is_purchasable": True, "prices": {"price": "100"}},
             {"id": 2, "name": "B", "is_in_stock": True, "is_purchasable": True, "prices": {"price": "200"}}]
    assert pick_product(items)["id"] == 2
    assert pick_product(items) == {"id": 2, "name": "B", "price": "200"}
    assert pick_product({"code": "rest_no_route"}) is None


def test_pick_product_takes_the_first_eligible_and_skips_junk():
    from mandacaru.src.scanner.woo import pick_product

    ok = {"is_in_stock": True, "is_purchasable": True}
    items = [
        "junk", None, 7,
        {**ok, "id": "3", "name": "string id", "prices": {"price": "1"}},
        {**ok, "id": True, "name": "bool id", "prices": {"price": "1"}},
        {**ok, "name": "no id"},
        {"id": 4, "is_in_stock": "yes", "is_purchasable": True},
        {"id": 5, "is_in_stock": True, "is_purchasable": 1},
        {"id": 6, "is_in_stock": True},
        {**ok, "id": 8, "name": "first", "prices": {"price": "300"}},
        {**ok, "id": 9, "name": "second", "prices": {"price": "100"}},
    ]
    assert pick_product(items) == {"id": 8, "name": "first", "price": "300"}


def test_pick_product_bounds_and_defaults_attacker_strings():
    from mandacaru.src.scanner.woo import pick_product

    ok = {"is_in_stock": True, "is_purchasable": True, "id": 1}
    long = pick_product([{**ok, "name": "n" * 1000, "prices": {"price": "9" * 1000}}])
    assert long["name"] == "n" * 300 and long["price"] == "9" * 300
    assert pick_product([ok]) == {"id": 1, "name": "", "price": ""}
    for prices in (None, "5", [], {"price": 5}, {"price": None}):
        assert pick_product([{**ok, "name": "x", "prices": prices}]) == {"id": 1, "name": "x", "price": ""}
    assert pick_product([{**ok, "name": 5}])["name"] == ""


@pytest.mark.parametrize("products", [None, "x", 3, {}, {"id": 1}, (), [], [{}]])
def test_pick_product_without_a_product_is_none(products):
    from mandacaru.src.scanner.woo import pick_product

    assert pick_product(products) is None


def test_add_to_cart_url_is_built_not_taken_from_the_api():
    from mandacaru.src.scanner.woo import add_to_cart_url

    assert add_to_cart_url("https://s.test/", 2) == "https://s.test/?add-to-cart=2"
    assert add_to_cart_url("https://s.test/shop/", 17) == "https://s.test/shop/?add-to-cart=17"


def test_cart_item_count():
    from mandacaru.src.scanner.woo import cart_item_count

    assert cart_item_count({"items_count": 1}) == 1
    assert cart_item_count({"items_count": 0}) == 0
    assert cart_item_count("junk") == 0
    for junk in (None, [], {}, {"items_count": "3"}, {"items_count": True}, {"items_count": -2},
                 {"items_count": 1.0}, {"items_count": None}):
        assert cart_item_count(junk) == 0


@pytest.mark.parametrize("content", [
    "WooCommerce 10.9.0 is out",
    "WooCommerce 10.9.0 beta",
    "WooCommerce 10.9.0-beta",
    "WooCommerce 10.9.0.1",
], ids=["prose", "beta-word", "beta-suffix", "four-parts"])
def test_generator_reading_needs_the_content_to_end_at_the_version(content):
    from mandacaru.src.scanner.woo import woocommerce_version

    asset = '<script src="/wp-content/plugins/woocommerce/assets/js/a.js?ver=10.7.0"></script>'
    for tag in ('<meta property="og:description" content="{}">', "<meta property='og:description' content='{}'>"):
        found = woocommerce_version(tag.format(content) + asset)
        assert found == {"version": "10.7.0", "parts": [10, 7, 0], "source": "asset"}


def test_generator_reading_closes_on_the_quote_that_opened_it_and_allows_padding():
    from mandacaru.src.scanner.woo import woocommerce_version

    assert woocommerce_version("<meta name='generator' content='WooCommerce 10.8.2'>")["parts"] == [10, 8, 2]
    assert woocommerce_version('<meta name="generator" content="WooCommerce  10.8.2 ">')["parts"] == [10, 8, 2]
    assert woocommerce_version("<meta content=\"WooCommerce 10.8.2'>") is None  # mismatched quotes


def test_version_is_read_from_the_served_body_only():
    """Without a served body there is no version: the rendered DOM (which the page's own scripts
    can write a generator tag into) is never read for it."""
    from mandacaru.src.scanner.engine import served_woocommerce_version

    assert served_woocommerce_version(None) is None
    assert served_woocommerce_version(b'<meta name="generator" content="WooCommerce 10.8.2">')["version"] == "10.8.2"
