"""The checkout test run's driver: from the store's cart to the loaded checkout page.

The engine runs it through ``LoadOptions(checkout=CheckoutDriver(...))`` (engine.py):

* ``prepare(ctx)`` runs before the context has a page. Through ``ctx.request`` (the context's
  cookies, the same launch-level egress proxy) it asks the Store API for the cheapest in-stock
  simple product, loads the classic add-to-cart URL **once**, reads the cart, and finds the
  checkout URL the way a shopper would: the cart page's "Proceed to checkout" link (localized
  stores translate the slug), else the cart page's ``wcSettings.storePages.checkout.permalink`` (a
  block cart's served HTML has no Proceed link), else the survey's checkout URL, else
  ``<root>checkout/``. False
  means stop (``stopped`` set); the engine then never navigates.
* ``exercise(page, cdp, gate, frame_id)`` runs once the checkout page has settled, before the
  engine's analysis half. It recognises what landed: a bot check, a login form, a store that
  isn't open, or the classic or block checkout. On a checkout it then tries the payment methods
  (at most 5, a ``checkout_snapshot`` after each), selects the card-taking one, fills the fixed
  test details and the test card (card inputs of the top document only: never a provider's or any
  other frame), ticks the terms box, and, only while ``gate.confirmed`` holds, arms the gate and
  clicks Place Order with the mouse at the point ``place_order_cover`` gave, unless a child frame's
  box holds that point (the click would go into the frame). ``confirmed`` is read
  before arming and again as the last thing before the click; the page's URL is checked to be on
  the store's site before every method, every fill and the click. After the click it waits
  ``CLICK_WAIT_S`` and reads the gate's failed requests: an order request among them means the
  order was submitted and blocked; none means the page sent no order request (``no_submit``).

Every URL requested or navigated to must be on the store's site (``site_identity.on_site``, the
root's scheme port) and pass ``host_allowed``; a redirect is followed by hand, hop by hop, under
the same checks, and a cart link that leaves the site is never followed. The add-to-cart URL is
built here (never taken from the API) and never requested twice, not even through a redirect.

Everything the store returns is attacker input: bodies are read up to ``MAX_FETCH_BYTES`` (by
Content-Length) and searched over their first ``MAX_CHARS`` characters with bounded regexes, and
stored text is cut. DOM work goes through Playwright locators (its utility world), never the
page's main world, so the eval capture's seal stays valid and no main-world read of a card input
is ever made by the scanner (check and the visibility tests are Playwright's own utility-world
actions; the snapshot and cover probes run in isolated worlds). Fields are filled without any
keyboard input: from an isolated world, the native value setter and then input, change and blur
events, so no focus handler can steer the test card into a frame. After ``prepare`` nothing is
requested or navigated to by the driver: no ``goto`` and no ``ctx.request``, so no add-to-cart URL.
``deadline`` is absolute ``time.monotonic()`` seconds, checked before each step, each method and
each field.
"""
import asyncio
import html as htmllib
import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from playwright.async_api import Error as PlaywrightError

from .card_match import TEST_CARDS
from .card_read import checkout_snapshot, place_order_cover
from .card_watch import CARD_SELECTOR
from .challenge import looks_like_challenge
from .netguard import HostCheck, host_is_public
from .site_findings import STOP_REASONS  # noqa: F401  (the stop codes; re-exported)
from .site_identity import on_site
from .woo import add_to_cart_url, cart_item_count, pick_product, products_query_url


STEPS = ("product", "cart", "checkout", "methods", "fill", "guard", "click")

MAX_CHARS = 2_000_000            # of a fetched or rendered document, as page_picker and woo
MAX_FETCH_BYTES = 4_000_000      # a response larger than this (by Content-Length) is not read
MAX_REDIRECTS = 5
REQUEST_TIMEOUT_MS = 10_000      # per request, and never past the deadline
LOCATOR_TIMEOUT_S = 5.0
MAX_NAME_CHARS = 100
MAX_PRICE_CHARS = 60
MAX_URL_CHARS = 300

_TITLE_RE = re.compile(r"<title\b[^>]{0,200}>([^<]{0,1000})", re.IGNORECASE)
# ``wc_add_to_cart_params = {..."cart_url":"https:\/\/shop\/cart\/"...}``: a JSON string value.
_CART_URL_RE = re.compile(r'"cart_url"\s{0,5}:\s{0,5}"((?:[^"\\\r\n]|\\.){1,2000})"')
# One ``<a ...>`` start tag (as page_picker's tokenizer), then its class and href inside it.
# The block cart's settings, as WooCommerce's AssetDataRegistry prints them:
# ``var wcSettings = JSON.parse( decodeURIComponent( '<rawurlencoded JSON, esc_js>' ) );``
_WC_SETTINGS_RE = re.compile(r"var\s{1,10}wcSettings\s{0,10}=\s{0,10}JSON\.parse\(\s{0,10}"
                             r"decodeURIComponent\(\s{0,10}'")
MAX_WC_SETTINGS_CHARS = 1_000_000  # of the quoted argument (a real store's: ~130 000)
_ANCHOR_RE = re.compile(r"<a\s[^<>]{0,4096}>", re.IGNORECASE)
_CLASS_ATTR_RE = re.compile(r"""\sclass\s{0,20}=\s{0,20}(?:"([^"]{0,1000})"|'([^']{0,1000})'|([^\s"'>]{1,1000}))""",
                            re.IGNORECASE)
_HREF_ATTR_RE = re.compile(r"""\shref\s{0,20}=\s{0,20}(?:"([^"]{0,2000})"|'([^']{0,2000})'|([^\s"'>]{1,2000}))""",
                           re.IGNORECASE)

# ---- the methods, the form and the click
MAX_METHODS = 5
MAX_METHOD_CHARS = 60
MAX_RADIOS = 50          # payment radios looked at per round
MAX_CARD_INPUTS = 30     # card inputs looked at
MAX_VALUE_CHARS = 200    # of a radio's value attribute, as read
SETTLE_S = 3.0           # after each method: network idle, then no request in flight, at most this long
QUIET_S = 0.5            # how long "no request in flight" must hold
CLICK_WAIT_S = 5.0       # after the click, for anything it sets off
ACTION_TIMEOUT_S = 5.0   # one locator action, and never past the deadline
PROBE_TIMEOUT_S = 5.0    # one isolated-world probe (snapshot, cover)
COVER_RECHECKS = 3       # a cover is asked about again this many times, the button centred first
COVER_RECHECK_S = 0.5    # apart (a cookie bar, a chat launcher or blockUI's overlay can let go)

METHOD_SELECTOR = ('input[type="radio"][name="payment_method"], '
                   'input[type="radio"][name="radio-control-wc-payment-method-options"]')
PLACE_ORDER_SELECTORS = {"classic": "#place_order", "block": ".wc-block-components-checkout-place-order-button"}
TERMS_SELECTOR = '#terms, .wc-block-checkout__terms input[type="checkbox"]'
CARD_INPUT_SELECTOR = CARD_SELECTOR.replace(":is(input,select)", "input", 1)
# The fixed fake details (the global constraints). Each field's input: id <billing|shipping><_|-><field>.
BILLING = (("first_name", "Mandacaru"), ("last_name", "Check"), ("address_1", "1 Test Street"),
           ("city", "Testville"), ("postcode", "10001"), ("phone", "5555550100"))
EMAIL = "checkout-check@checkout-check.invalid"
EMAIL_SELECTORS = ("#billing_email", "#email")
CARD_EXPIRY, CARD_EXP_MONTH, CARD_EXP_YEAR, CARD_CVC = "12 / 34", "12", "2034", "123"
# Elements that hold another document: a click on one goes into that document.
FRAME_TAGS = ("iframe", "frame", "object", "embed", "fencedframe", "portal")

ORDER_ROUTE = "/wc/store/v1/checkout"
MAX_FRAMES_CHECKED = 200  # child frames whose box is checked against the click point; more: no click

# The form, read and set without the keyboard, in a fresh isolated world of the top document (where
# the page's scripts can't redefine what is called, and the value getters it hooks aren't used):
# the fields matching each selector (in the document and its open shadow roots, not in frames) are
# kept in that world only, and described. __GROUPS__ is [[selector, cap], ...].
_FIELDS_JS = r"""
(() => {
  const roots = [document];
  let walked = 0;
  for (let r = 0; r < roots.length && r < 50; r++) {
    const all = roots[r].querySelectorAll('*');
    for (let i = 0; i < all.length && walked < 20000; i++, walked++) {
      if (all[i].shadowRoot) roots.push(all[i].shadowRoot);
    }
  }
  const visible = (el) => {
    const b = el.getBoundingClientRect();
    return b.width > 0 && b.height > 0 && getComputedStyle(el).visibility === 'visible';
  };
  const cut = (v) => (typeof v === 'string' ? v.slice(0, 200) : '');
  const kept = [], out = [];
  for (const [selector, cap] of __GROUPS__) {
    const found = [];
    for (const root of roots) {
      let list = [];
      try { list = root.querySelectorAll(selector); } catch (e) { list = []; }
      for (let i = 0; i < list.length && found.length < cap; i++) found.push(list[i]);
      if (found.length >= cap) break;
    }
    out.push(found.map((el) => {
      kept.push(el);
      return { i: kept.length - 1, visible: visible(el), editable: !el.disabled && !el.readOnly,
               empty: el.value === '', autocomplete: cut(el.getAttribute('autocomplete')),
               name: cut(el.getAttribute('name')), id: cut(el.getAttribute('id')) };
    }));
  }
  globalThis.__mandacaruFields = kept;
  return out;
})()
"""
# Set one kept field: the native value setter (a React-controlled input sees the change), then
# bubbling input and change, then blur and focusout. Focus never moves: nothing is typed.
_SET_JS = r"""
((i, v) => {
  const el = (globalThis.__mandacaruFields || [])[i];
  if (!el || !el.isConnected) return false;
  const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v);
  el.dispatchEvent(new InputEvent('input', {bubbles: true, composed: true}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
  el.dispatchEvent(new FocusEvent('blur'));
  el.dispatchEvent(new FocusEvent('focusout', {bubbles: true, composed: true}));
  return el.value !== '';  // an input whose type rejected the value (type=number and "12 / 34") is empty
})(__I__, __V__)
"""

_CARD_ROLES = (  # (role, substrings of the name or id), the first match wins
    ("card_cvc", ("cvc", "cvv", "cvn", "csc", "cardcode", "card_code", "card-code")),
    ("card_exp", ("exp",)),
    ("card_number", ("cardnum", "card_num", "card-num", "card[num", "ccnum", "cc_num", "cc-num", "cardno",
                     "card_no", "cardnumber")),
)
_AUTOCOMPLETE_ROLES = {"cc-number": "card_number", "cc-exp": "card_expiry", "cc-exp-month": "card_exp_month",
                       "cc-exp-year": "card_exp_year", "cc-csc": "card_cvc"}

CLASSIC_SELECTOR = "form.checkout"
BLOCK_SELECTOR = ".wc-block-checkout, .wp-block-woocommerce-checkout, .wc-block-components-checkout-place-order-button"
LOGIN_SELECTOR = "form.woocommerce-form-login"
NOT_OPEN_SELECTOR = "body.coming-soon"


class _OutOfTime(Exception):
    pass


def _first_group(match: "re.Match[str]") -> str:
    return next((g for g in match.groups() if g is not None), "")


def anchor_hrefs(html: str, classes: Tuple[str, ...]) -> List[str]:
    """The hrefs (entity-decoded, in document order) of ``<a>`` tags whose class list holds one of
    ``classes``. Bounded: the first ``MAX_CHARS`` characters, one tag at most 4 096 characters."""
    out = []
    for tag in _ANCHOR_RE.finditer((html or "")[:MAX_CHARS]):
        text = tag.group(0)
        klass, href = _CLASS_ATTR_RE.search(text), _HREF_ATTR_RE.search(text)
        if not klass or not href:
            continue
        if set(_first_group(klass).split()) & set(classes):
            out.append(htmllib.unescape(_first_group(href)).strip())
    return out


def cart_url_param(html: str) -> Optional[str]:
    """``wc_add_to_cart_params.cart_url`` in a page's HTML (a JSON string, ``\\/`` escaped), or None."""
    match = _CART_URL_RE.search((html or "")[:MAX_CHARS])
    if not match:
        return None
    try:
        value = json.loads('"' + match.group(1) + '"')
    except ValueError:
        return None
    return value.strip() if isinstance(value, str) else None


def wc_settings_checkout_url(html: Optional[str]) -> Optional[str]:
    """``wcSettings.storePages.checkout.permalink`` from a page's HTML (the block cart's served
    HTML has no Proceed link, but every block page carries ``wcSettings``), or None. It is the
    store's configured checkout page, so its localized slug. Bounded: the first ``MAX_CHARS``
    characters, an argument of at most ``MAX_WC_SETTINGS_CHARS`` that must close within them."""
    text = (html or "")[:MAX_CHARS]
    match = _WC_SETTINGS_RE.search(text)
    if not match:
        return None
    start = end = match.end()
    limit = min(len(text), start + MAX_WC_SETTINGS_CHARS + 1)
    while True:
        end = text.find("'", end, limit)
        if end < 0:
            return None
        backslashes = 0
        while end - backslashes - 1 >= start and text[end - backslashes - 1] == "\\":
            backslashes += 1
        if backslashes % 2 == 0:
            break
        end += 1
    try:
        settings = json.loads(unquote(text[start:end].replace("\\'", "'")))  # esc_js, then rawurlencode
    except ValueError:
        return None
    pages = settings.get("storePages") if isinstance(settings, dict) else None
    checkout = pages.get("checkout") if isinstance(pages, dict) else None
    permalink = checkout.get("permalink") if isinstance(checkout, dict) else None
    return permalink.strip()[:2000] if isinstance(permalink, str) and permalink.strip() else None


# A store that isn't open names itself so in a whole part of its title ("Coming Soon",
# "Acme – Under Maintenance"); a product or store name holding the word ("Acme Maintenance
# Supplies") is not that.
_NOT_OPEN_TITLES = frozenset(("coming soon", "maintenance", "maintenance mode", "under maintenance",
                              "site under maintenance", "down for maintenance", "under construction"))
_TITLE_SEPARATORS_RE = re.compile(r"\s[|\u2013\u2014\-:\u00b7\u00bb]\s")


def not_open_title(title: str) -> bool:
    """A part of ``title`` (split on the usual separators) is a "not open" phrase as a whole."""
    return any(part.strip(" !.").lower() in _NOT_OPEN_TITLES for part in _TITLE_SEPARATORS_RE.split(title or ""))


def _title(html: str) -> str:
    match = _TITLE_RE.search((html or "")[:MAX_CHARS])
    return " ".join(htmllib.unescape(match.group(1)).split())[:200] if match else ""


def card_role(autocomplete: Optional[str], name: Optional[str], ident: Optional[str]) -> Optional[str]:
    """What a card input takes: ``card_number``, ``card_expiry``, ``card_exp_month``,
    ``card_exp_year`` or ``card_cvc`` (from its autocomplete token, else its name and id), or None."""
    for token in (autocomplete or "")[:200].lower().split():
        if token in _AUTOCOMPLETE_ROLES:
            return _AUTOCOMPLETE_ROLES[token]
    text = ((name or "")[:200] + " " + (ident or "")[:200]).lower()
    for role, parts in _CARD_ROLES:
        if any(part in text for part in parts):
            if role == "card_exp":
                if "month" in text or "_mm" in text or "-mm" in text:
                    return "card_exp_month"
                if "year" in text or "_yy" in text or "-yy" in text:
                    return "card_exp_year"
                return "card_expiry"
            return role
    return None


def card_value(role: str, card: str) -> Optional[str]:
    """The text typed into a card input of ``role``. The number only when ``card`` is one of the
    published test numbers (``card_match.TEST_CARDS``); None otherwise."""
    if role == "card_number":
        return card if card in TEST_CARDS else None
    return {"card_expiry": CARD_EXPIRY, "card_exp_month": CARD_EXP_MONTH, "card_exp_year": CARD_EXP_YEAR,
            "card_cvc": CARD_CVC}.get(role)


def is_order_request(request: Any, store_host: str) -> bool:
    """``request`` (a ``GateRequest``) is an order: its effective method (the override, else the
    method, any case) is POST, on the store's site, to ``/wc/store/v1/checkout`` (under ``wp-json`` or
    as ``?rest_route=``) or ``?wc-ajax=checkout``. A POST overridden to PUT on the same route is the
    block checkout's totals update, not an order."""
    # The effective method: the gate records an override (header or ``_method``) in its original case.
    effective = getattr(request, "method_override", None) or getattr(request, "method", None) or ""
    if str(effective).upper() != "POST":
        return False
    try:
        parts = urlsplit(str(getattr(request, "url", "") or ""))
        host = parts.hostname or ""
    except ValueError:
        return False
    if not host or not on_site(host, store_host):
        return False
    segments = parts.path.split("/")
    if "wp-json" in segments:
        if ("/" + "/".join(segments[segments.index("wp-json") + 1:])).rstrip("/") == ORDER_ROUTE:
            return True
    last: Dict[str, str] = {}
    for key, value in parse_qsl(parts.query, keep_blank_values=True):  # PHP keeps the last of a repeated key
        last[key] = value
    return last.get("rest_route", "").rstrip("/") == ORDER_ROUTE or last.get("wc-ajax") == "checkout"


def _tag(by: str) -> str:
    """The tag name of ``place_order_cover``'s ``by`` (``tag#id.class``)."""
    return re.split(r"[#.]", by or "", maxsplit=1)[0].lower()


class _InFlight:
    """The page's requests not yet finished or failed (Playwright's own events, no page code)."""

    def __init__(self, page: Any) -> None:
        self.page = page
        self.open: set = set()
        page.on("request", self._start)
        page.on("requestfinished", self._end)
        page.on("requestfailed", self._end)

    def _start(self, request: Any) -> None:
        if len(self.open) < 1000:
            self.open.add(request)

    def _end(self, request: Any) -> None:
        self.open.discard(request)

    def close(self) -> None:
        for event, handler in (("request", self._start), ("requestfinished", self._end), ("requestfailed", self._end)):
            try:
                self.page.remove_listener(event, handler)
            except Exception:
                pass


def _port(parts) -> Optional[int]:
    try:
        port = parts.port
    except ValueError:
        return None
    return port if port is not None else {"http": 80, "https": 443}.get(parts.scheme.lower())


class CheckoutDriver:
    def __init__(self, root: str, store_host: str, card: str, deadline: float,
                 checkout_url: Optional[str] = None, host_allowed: Optional[HostCheck] = None):
        """``root`` is the store's root URL (ends in ``/``), ``store_host`` the survey's site host,
        ``card`` the published test number (``card_match.pick_test_card``), ``deadline`` absolute
        ``time.monotonic()`` seconds. ``checkout_url`` is the survey's (phase 1) guess, the last
        fallback. ``host_allowed`` is the scan's egress policy; the engine sets its own when this
        is None (``host_is_public`` otherwise)."""
        self.root = root if root.endswith("/") else root + "/"
        self.store_host = store_host
        self.card = card
        self.deadline = deadline
        self.survey_checkout_url = checkout_url
        self.host_allowed = host_allowed
        self.checkout_url: Optional[str] = None  # what the engine navigates to once prepare() is done
        self.landing_status: Optional[int] = None  # the engine sets the landing's HTTP status before exercise()
        self.tracer: Any = None  # the load's ScriptTracer; the engine sets it before exercise()
        self.method_from: Optional[int] = None  # len(tracer.records) just before the first method selection
        self.record: Dict[str, Any] = {
            "steps": [], "product": None, "kind": None, "methods": [], "method": None, "filled": [],
            "card_last4": card[-4:] if isinstance(card, str) and len(card) >= 4 else None,
            "clicked": False, "order_request_failed": False, "stopped": None, "checkout_url": None,
            "snapshots": [], "cover": None, "guard": None, "not_clicked": None, "no_submit": False,
            "card_typed": False,
        }
        self._root_scheme_port = _port(urlsplit(self.root))
        self._at = "product"  # the step under way, for a deadline hit inside a request

    # ---------- bookkeeping

    @property
    def stopped(self) -> Optional[str]:
        return self.record["stopped"]

    def _step(self, step: str, ok: bool, why: str = "") -> None:
        self.record["steps"].append({"step": step, "ok": bool(ok), "why": why[:200]})

    def _stop(self, step: str, reason: str, why: str = "") -> bool:
        self._step(step, False, why or reason)
        self.record["stopped"] = reason
        return False

    def _left_s(self) -> float:
        return self.deadline - time.monotonic()

    def _check_time(self, step: str) -> bool:
        """False (and stopped "deadline") once the deadline has passed."""
        self._at = step
        if time.monotonic() >= self.deadline:
            self._stop(step, "deadline")
            return False
        return True

    # ---------- the store's own URLs

    async def _allowed(self, url: str) -> bool:
        """On the store's site, at the root's port, http(s), and allowed by the egress policy."""
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        host = parts.hostname or ""
        if parts.scheme.lower() not in ("http", "https") or not host:
            return False
        if not on_site(host, self.store_host) or _port(parts) != self._root_scheme_port:
            return False
        check = self.host_allowed or host_is_public
        try:
            return bool(await check(host))
        except Exception as exc:  # a failed check blocks
            print(f"[checkout] host check failed for {host[:100]!r}: {exc!r}")
            return False

    async def _get(self, ctx: Any, url: str) -> Optional[Tuple[str, int, str]]:
        """GET ``url`` through ``ctx.request``, following on-site redirects by hand. Returns
        (final URL, status, text) or None when a URL wasn't allowed, the request failed or the body
        was too large. A redirect to an add-to-cart URL is never followed. Raises _OutOfTime."""
        for hop in range(MAX_REDIRECTS + 1):
            if not await self._allowed(url):
                print(f"[checkout] not requested (off the store's site or not allowed): {url[:MAX_URL_CHARS]!r}")
                return None
            if hop and "add-to-cart" in url.lower():
                return None
            timeout = min(REQUEST_TIMEOUT_MS, self._left_s() * 1000)
            if timeout <= 0:
                raise _OutOfTime()
            try:
                resp = await ctx.request.get(url, max_redirects=0, timeout=timeout)
            except PlaywrightError as exc:
                print(f"[checkout] request failed for {url[:MAX_URL_CHARS]!r}: {str(exc)[:200]}")
                if self._left_s() <= 0:
                    raise _OutOfTime()
                return None
            try:
                status = resp.status
                if 300 <= status < 400:
                    location = resp.headers.get("location")
                    if not location:
                        return url, status, ""
                    url = urljoin(url, location.strip())
                    continue
                try:
                    length = int(resp.headers.get("content-length") or 0)
                except ValueError:
                    length = 0
                if length > MAX_FETCH_BYTES:
                    return None
                try:
                    body = await resp.body()
                except PlaywrightError as exc:
                    print(f"[checkout] body unavailable for {url[:MAX_URL_CHARS]!r}: {str(exc)[:200]}")
                    return None
                return url, status, body[:MAX_FETCH_BYTES].decode("utf-8", "replace")[:MAX_CHARS]
            finally:
                try:
                    await resp.dispose()
                except PlaywrightError:
                    pass
        return None

    async def _get_json(self, ctx: Any, url: str) -> Any:
        got = await self._get(ctx, url)
        if got is None or not (200 <= got[1] < 300):
            return None
        try:
            return json.loads(got[2])
        except ValueError:
            return None

    async def _first_allowed(self, candidates: List[Optional[str]], base: str) -> Optional[str]:
        for candidate in candidates:
            if not isinstance(candidate, str) or not candidate:
                continue
            url = urljoin(base, candidate)
            if await self._allowed(url):
                return url
        return None

    # ---------- before the page: product, cart, checkout URL

    async def prepare(self, ctx: Any) -> bool:
        """Pick a product, add it to the cart once, check the cart and find the checkout URL.
        False means stop, with ``stopped`` set."""
        try:
            return await self._prepare(ctx)
        except _OutOfTime:
            return self._stop(self._at, "deadline")

    async def _prepare(self, ctx: Any) -> bool:
        if not self._check_time("product"):
            return False
        product = pick_product(await self._get_json(ctx, products_query_url(self.root)))
        if product is None:
            return self._stop("product", "no_product")
        self.record["product"] = {"name": product["name"][:MAX_NAME_CHARS], "price": product["price"][:MAX_PRICE_CHARS]}
        self._step("product", True)

        if not self._check_time("cart"):
            return False
        # Exactly once: a second load would add a second unit. Whatever happens, no retry.
        added = await self._get(ctx, add_to_cart_url(self.root, product["id"]))
        added_html = added[2] if added is not None else ""
        added_url = added[0] if added is not None else self.root
        if not self._check_time("cart"):
            return False
        if cart_item_count(await self._get_json(ctx, urljoin(self.root, "wp-json/wc/store/v1/cart"))) == 0:
            return self._stop("cart", "cart_empty")
        self._step("cart", True)

        if not self._check_time("checkout"):
            return False
        # The cart page, as a shopper reaches it: the store's own cart URL, else its "View cart" link.
        cart = await self._first_allowed(
            [cart_url_param(added_html)] + anchor_hrefs(added_html, ("wc-forward",)) + ["cart/"],
            added_url if added is not None else self.root)
        links: List[str] = []
        cart_page_url = self.root
        if cart is not None:
            if not self._check_time("checkout"):
                return False
            got = await self._get(ctx, cart)
            if got is not None and 200 <= got[1] < 300:
                cart_page_url = got[0]
                links = anchor_hrefs(got[2], ("checkout-button", "wc-block-cart__submit-button"))
                # a block cart has no Proceed link in its served HTML: its wcSettings name the page
                settings_url = wc_settings_checkout_url(got[2])
                if settings_url is not None:
                    links.append(settings_url)
        checkout = (await self._first_allowed(links, cart_page_url)
                    or await self._first_allowed([self.survey_checkout_url, "checkout/"], self.root))
        if checkout is None:
            return self._stop("checkout", "no_checkout", "no checkout URL on the store's site")
        self.checkout_url = checkout
        self.record["checkout_url"] = checkout[:MAX_URL_CHARS]
        return True

    # ---------- on the loaded checkout page

    async def _count(self, page: Any, selector: str) -> int:
        try:
            return await asyncio.wait_for(page.locator("css=" + selector).count(),
                                          max(0.1, min(LOCATOR_TIMEOUT_S, self._left_s())))
        except (PlaywrightError, asyncio.TimeoutError) as exc:
            print(f"[checkout] locator count failed: {str(exc)[:200]}")
            return 0

    async def exercise(self, page: Any, cdp: Any, gate: Any, frame_id: str) -> None:
        """Recognise the landing; on a checkout, try the methods, fill the form and (with a confirmed
        gate only) arm it and click Place Order. The record says what happened, or why it stopped."""
        if not self._check_time("checkout"):
            return
        if page.is_closed():
            self._stop("checkout", "no_checkout", "the page closed")
            return
        landing = page.url
        try:
            html = (await asyncio.wait_for(page.content(), max(0.1, min(LOCATOR_TIMEOUT_S, self._left_s())))
                    )[:MAX_CHARS]
        except (PlaywrightError, asyncio.TimeoutError) as exc:
            print(f"[checkout] page content unavailable: {str(exc)[:200]}")
            html = ""
        title = _title(html)
        if looks_like_challenge(self.landing_status, title, html):
            self._stop("checkout", "challenge")
            return
        try:
            parts = urlsplit(landing)
            path, host = parts.path, parts.hostname or ""
        except ValueError:
            path, host = "", ""
        if path.rstrip("/").endswith("my-account"):
            self._stop("checkout", "login")
            return
        if not_open_title(title) or await self._count(page, NOT_OPEN_SELECTOR):
            self._stop("checkout", "not_open")
            return
        if not on_site(host, self.store_host):
            self._stop("checkout", "no_checkout", "the checkout left the store's site")
            return
        if not self._check_time("checkout"):
            return
        # The checkout's own markup first: a classic checkout with login or registration at checkout
        # on also carries WooCommerce's returning-customer login form, hidden (form-login.php).
        if await self._count(page, CLASSIC_SELECTOR):
            self.record["kind"] = "classic"
        elif await self._count(page, BLOCK_SELECTOR):
            self.record["kind"] = "block"
        elif await self._count(page, LOGIN_SELECTOR):
            self._stop("checkout", "login")
            return
        else:
            self._stop("checkout", "no_checkout")
            return
        self._step("checkout", True, self.record["kind"])
        inflight = _InFlight(page)
        try:
            await self._checkout(page, cdp, gate, frame_id, inflight)
        except _OutOfTime:
            self._stop(self._at, "deadline")
        finally:
            inflight.close()

    # ---------- methods, form, guard and click

    def _timeout_s(self, cap: float = ACTION_TIMEOUT_S) -> float:
        left = self._left_s()
        if left <= 0:
            raise _OutOfTime()
        return max(0.1, min(cap, left))

    async def _bounded(self, make: Any, cap: float = ACTION_TIMEOUT_S) -> Any:
        """``await make()`` within min(cap, time left). The bound is taken first, so with no time
        left nothing is started (raises _OutOfTime)."""
        timeout = self._timeout_s(cap)
        return await asyncio.wait_for(make(), timeout)

    async def _on_store(self, page: Any, step: str) -> bool:
        """The page is still on the store's site (the same test as every URL prepare() used);
        else the run stops here, before anything is typed or clicked."""
        try:
            allowed = not page.is_closed() and await self._bounded(lambda: self._allowed(page.url))
        except asyncio.TimeoutError:
            allowed = False
        if allowed:
            return True
        self._stop(step, "no_checkout", "the page left the store's site")
        return False

    async def _ready(self, page: Any, step: str) -> bool:
        """Before each method, field and the click: time left, and still on the store's site."""
        return self._check_time(step) and await self._on_store(page, step)

    async def _snapshot(self, cdp: Any, frame_id: str, after: str) -> Dict[str, Any]:
        try:
            snap = await self._bounded(lambda: checkout_snapshot(cdp, frame_id), PROBE_TIMEOUT_S)
        except (PlaywrightError, RuntimeError, asyncio.TimeoutError) as exc:
            print(f"[checkout] snapshot failed: {str(exc)[:200]}")
            snap = {"card_inputs": 0, "provider_frames": []}
        entry = {"after": after[:MAX_METHOD_CHARS], "card_inputs": snap["card_inputs"],
                 "provider_frames": snap["provider_frames"]}
        self.record["snapshots"].append(entry)
        return entry

    async def _settle(self, page: Any, inflight: _InFlight) -> None:
        """Network idle (at most SETTLE_S), then no request of the page in flight for QUIET_S,
        within the same SETTLE_S. The first returns at once once the document has been idle.
        Never past the deadline: with no time left it raises _OutOfTime (Playwright reads a
        timeout of 0 as no timeout)."""
        left = self._left_s()
        if left <= 0:
            raise _OutOfTime()
        budget = min(SETTLE_S, left)
        start = time.monotonic()
        try:
            await asyncio.wait_for(page.wait_for_load_state("networkidle", timeout=max(1.0, budget * 1000)),
                                   budget + 0.5)
        except (PlaywrightError, asyncio.TimeoutError):
            pass
        quiet_since: Optional[float] = None
        while time.monotonic() - start < budget:
            now = time.monotonic()
            if inflight.open:
                quiet_since = None
            elif quiet_since is None:
                quiet_since = now
            elif now - quiet_since >= QUIET_S:
                return
            await asyncio.sleep(0.05)

    async def _visible(self, locator: Any) -> bool:
        try:
            return bool(await self._bounded(locator.is_visible))
        except (PlaywrightError, asyncio.TimeoutError):
            return False

    async def _method_values(self, main: Any) -> List[str]:
        """The payment radios' values, in document order (at most MAX_RADIOS; "" for none)."""
        radios = main.locator(METHOD_SELECTOR)
        try:
            count = await self._bounded(radios.count)
        except (PlaywrightError, asyncio.TimeoutError):
            return []
        values = []
        for i in range(min(count, MAX_RADIOS)):
            try:
                value = await radios.nth(i).get_attribute("value", timeout=self._timeout_s() * 1000)
            except PlaywrightError:
                value = None
            values.append((value or "")[:MAX_VALUE_CHARS])
        return values

    async def _select(self, main: Any, value: str, mark: bool = False) -> bool:
        """Check the payment radio whose value is ``value`` (found again by index: the list may have
        been re-rendered). Never builds a selector from the page's value. ``mark``: take
        ``method_from`` (the tracer's record count) just before the check."""
        values = await self._method_values(main)
        if value not in values:
            return False
        radio = main.locator(METHOD_SELECTOR).nth(values.index(value))
        try:
            timeout_ms = self._timeout_s() * 1000
            if mark and self.tracer is not None:
                self.method_from = len(self.tracer.records)
            await radio.check(timeout=timeout_ms)
            return True
        except PlaywrightError as exc:
            print(f"[checkout] payment method not selected: {str(exc)[:200]}")
            return False

    async def _visible_cards(self, main: Any) -> int:
        """Visible card inputs of the top document (the snapshot counts hidden ones too)."""
        inputs = main.locator("css=" + CARD_SELECTOR)
        try:
            count = await self._bounded(inputs.count)
        except (PlaywrightError, asyncio.TimeoutError):
            return 0
        return sum([await self._visible(inputs.nth(i)) for i in range(min(count, MAX_CARD_INPUTS))])

    def _filled(self, name: str) -> None:
        if name not in self.record["filled"]:
            self.record["filled"].append(name)

    async def _world_eval(self, cdp: Any, context: int, expression: str) -> Any:
        out = await self._bounded(lambda: cdp.send("Runtime.evaluate", {
            "expression": expression, "contextId": context, "returnByValue": True}), PROBE_TIMEOUT_S)
        if not isinstance(out, dict) or out.get("exceptionDetails"):
            return None
        result = out.get("result")
        return result.get("value") if isinstance(result, dict) else None

    async def _set(self, cdp: Any, context: int, index: int, value: str) -> bool:
        try:
            done = await self._world_eval(cdp, context, _SET_JS.replace("__I__", str(int(index)))
                                          .replace("__V__", json.dumps(value)))
        except (PlaywrightError, RuntimeError, asyncio.TimeoutError) as exc:
            print(f"[checkout] field not filled: {str(exc)[:200]}")
            return False
        return done is True

    async def _fill_form(self, page: Any, cdp: Any, frame_id: str) -> bool:
        """The fixed details into visible, empty, editable fields, then the test card into the top
        document's visible card inputs, with no keyboard input at all (``_SET_JS`` in an isolated
        world). A provider's iframe, or any other frame, is never entered. False: stopped."""
        targets = [(f"{prefix}_{field}", value, [f'input[id="{prefix}{sep}{field}"]' for sep in ("_", "-")])
                   for field, value in BILLING for prefix in ("billing", "shipping")]
        targets.append(("email", EMAIL, list(EMAIL_SELECTORS)))
        groups = [[selector, 1] for _name, _value, selectors in targets for selector in selectors]
        groups.append([CARD_INPUT_SELECTOR, MAX_CARD_INPUTS])
        try:
            world = await self._bounded(lambda: cdp.send("Page.createIsolatedWorld", {
                "frameId": frame_id, "worldName": "mandacaru-checkout-fill"}), PROBE_TIMEOUT_S)
            context = world.get("executionContextId") if isinstance(world, dict) else None
            found = (await self._world_eval(cdp, context, _FIELDS_JS.replace("__GROUPS__", json.dumps(groups)))
                     if isinstance(context, int) else None)
        except (PlaywrightError, RuntimeError, asyncio.TimeoutError) as exc:
            print(f"[checkout] the form couldn't be read: {str(exc)[:200]}")
            found = None
        if not isinstance(found, list) or len(found) != len(groups):
            self._step("fill", False, "the form couldn't be read")
            return False
        fields = iter(found)
        for name, value, selectors in targets:
            matches = [next(fields) for _selector in selectors]
            for match in matches:
                field = match[0] if isinstance(match, list) and match else None
                if not (isinstance(field, dict) and field.get("visible") is True and field.get("editable") is True
                        and field.get("empty") is True and isinstance(field.get("i"), int)):
                    continue
                if not await self._ready(page, "fill"):
                    return False
                if await self._set(cdp, context, field["i"], value):
                    self._filled(name)
                break
        for field in next(fields) or []:
            if not (isinstance(field, dict) and field.get("visible") is True and field.get("editable") is True
                    and isinstance(field.get("i"), int)):
                continue
            role = card_role(field.get("autocomplete"), field.get("name"), field.get("id"))
            value = card_value(role, self.card) if role else None
            if value is None:
                continue
            if not await self._ready(page, "fill"):
                return False
            if await self._set(cdp, context, field["i"], value):
                self._filled(role)
                if role == "card_number":
                    self.record["card_typed"] = True
        return True

    async def _frame_at(self, page: Any, point: List[float]) -> bool:
        """A child frame's box (any depth, Playwright's own geometry) holds ``point``: a click there
        would go into that frame. Fails closed: too many frames, or a box that can't be read."""
        frames = [f for f in page.frames if f is not page.main_frame]
        if len(frames) > MAX_FRAMES_CHECKED:
            return True
        x, y = point
        for frame in frames:
            if frame.is_detached():
                continue
            try:
                element = await self._bounded(frame.frame_element)
                box = await self._bounded(element.bounding_box)
            except (PlaywrightError, asyncio.TimeoutError):
                if frame.is_detached():
                    continue
                return True
            if box and box["x"] <= x <= box["x"] + box["width"] and box["y"] <= y <= box["y"] + box["height"]:
                return True
        return False

    async def _tick_terms(self, page: Any, main: Any) -> bool:
        box = main.locator(TERMS_SELECTOR).first
        if not await self._visible(box):
            return True
        if not await self._ready(page, "fill"):
            return False
        try:
            if not await box.is_checked(timeout=self._timeout_s() * 1000):
                await box.check(timeout=self._timeout_s() * 1000)
            self._filled("terms")
        except PlaywrightError as exc:
            print(f"[checkout] terms box not ticked: {str(exc)[:200]}")
        return True

    async def _centre(self, cdp: Any, frame_id: str, selector: str) -> None:
        """Scroll Place Order to the viewport's centre, from a fresh isolated world (never the page's
        main world). ``selector`` is one of ours, never the page's."""
        script = ("(() => { const b = document.querySelector(" + json.dumps(selector) + "); "
                  "if (b) b.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'}); return !!b; })()")
        try:
            world = await self._bounded(lambda: cdp.send("Page.createIsolatedWorld", {
                "frameId": frame_id, "worldName": "mandacaru-place-order-centre"}), PROBE_TIMEOUT_S)
            context = world.get("executionContextId") if isinstance(world, dict) else None
            if isinstance(context, int):
                await self._world_eval(cdp, context, script)
        except (PlaywrightError, RuntimeError, asyncio.TimeoutError) as exc:
            print(f"[checkout] Place Order not centred: {str(exc)[:200]}")

    async def _cover(self, main: Any, cdp: Any, frame_id: str, selector: str) -> Dict[str, Any]:
        """``place_order_cover``; when the button is off-screen, scrolled into view and asked again.
        A cover is reported only if it persists: the button is centred, then asked about again up to
        ``COVER_RECHECKS`` times, ``COVER_RECHECK_S`` apart. What first sits over the button where
        the page left it (a fixed cookie bar, a chat launcher, a sticky footer, WooCommerce's own
        blockUI overlay while a review is in flight) isn't a cover once the button is clear of it;
        ``cleared_by`` then names it. The click point is the last probe's."""
        none = {"point": None, "covered": False, "by": ""}
        probe = lambda: place_order_cover(cdp, frame_id, selector)  # noqa: E731
        try:
            cover = await self._bounded(probe, PROBE_TIMEOUT_S)
            if cover["point"] is None and cover["by"] == "offscreen":
                try:
                    await main.locator(selector).first.scroll_into_view_if_needed(timeout=self._timeout_s() * 1000)
                except PlaywrightError as exc:
                    print(f"[checkout] Place Order not scrolled into view: {str(exc)[:200]}")
                cover = await self._bounded(probe, PROBE_TIMEOUT_S)
            if cover["covered"]:
                first_by = cover["by"]
                await self._centre(cdp, frame_id, selector)
                for _ in range(COVER_RECHECKS):
                    await asyncio.sleep(max(0.0, min(COVER_RECHECK_S, self._left_s())))
                    cover = await self._bounded(probe, PROBE_TIMEOUT_S)
                    if not cover["covered"]:
                        if cover["point"] is not None:
                            cover = dict(cover, cleared_by=first_by)  # what sat over it before it was centred
                        break
        except (PlaywrightError, RuntimeError, asyncio.TimeoutError) as exc:
            print(f"[checkout] Place Order cover check failed: {str(exc)[:200]}")
            return none
        return cover

    async def _checkout(self, page: Any, cdp: Any, gate: Any, frame_id: str, inflight: _InFlight) -> None:
        main = page.main_frame  # every locator below is the top document's: frames are never entered
        await self._snapshot(cdp, frame_id, "load")

        # 1. Each payment method in turn (at most 5, the list read again each time).
        attempted: List[str] = []  # every value tried (at most MAX_METHODS), selected or not
        tried: List[str] = []      # those actually selected, in order
        seen: Dict[str, Tuple[int, int]] = {}  # value -> (visible card inputs, visible provider frames)
        frames_at_load = sum(f["visible"] for f in self.record["snapshots"][0]["provider_frames"])
        while len(attempted) < MAX_METHODS:
            if not await self._ready(page, "methods"):
                return
            value = next((v for v in await self._method_values(main) if v not in attempted), None)
            if value is None:
                break
            selected = await self._select(main, value, mark=self.method_from is None)
            attempted.append(value)
            if not selected:
                continue  # not listed, no snapshot: it was never the page's state
            tried.append(value)
            self.record["methods"].append(value[:MAX_METHOD_CHARS])
            await self._settle(page, inflight)
            snap = await self._snapshot(cdp, frame_id, value)
            seen[value] = (await self._visible_cards(main), sum(f["visible"] for f in snap["provider_frames"]))
        why = "" if tried else ("no payment method could be selected" if attempted else "no payment methods listed")
        self._step("methods", bool(tried), why)

        # 2. The card-taking method: visible card inputs, else more visible provider frames than the
        # fewest any state showed (a frame in its own box), else the first.
        fewest = min([frames_at_load] + [frames for _cards, frames in seen.values()])
        chosen = next((v for v in tried if seen[v][0] > 0), None)
        if chosen is None:
            chosen = next((v for v in tried if seen[v][1] > fewest), None)
        if chosen is None and tried:
            chosen = tried[0]
        if chosen is not None:
            if chosen != tried[-1]:
                if not await self._ready(page, "methods"):
                    return
                if not await self._select(main, chosen):
                    self._step("methods", False, "the card-taking method couldn't be selected again")
                    return  # nothing is filled or clicked under a method that isn't the page's state
                await self._settle(page, inflight)
            self.record["method"] = chosen[:MAX_METHOD_CHARS]

        # 3. The form: the test details, the test card, the terms.
        if not await self._ready(page, "fill"):
            return
        if not (await self._fill_form(page, cdp, frame_id) and await self._tick_terms(page, main)):
            return
        self._step("fill", True)

        # 4. The guard. Never armed, and never clicked, without a confirmed gate.
        if not self._check_time("guard"):
            return
        if not gate.confirmed:
            self.record["guard"] = {"confirmed": False, "blocked_after_arm": 0}
            self.record["not_clicked"] = "guard"
            self._step("guard", False, "the order guard isn't available")
            return
        gate.arm()
        self.record["guard"] = {"confirmed": True, "blocked_after_arm": 0}
        self._step("guard", True)

        # 5. Place Order: a mouse click at the centre place_order_cover found, the way a shopper clicks.
        selector = PLACE_ORDER_SELECTORS[self.record["kind"]]
        cover = self.record["cover"] = await self._cover(main, cdp, frame_id, selector)
        point = cover["point"]
        if point is None:
            self.record["not_clicked"] = "no_button"
            self._step("click", False, "Place Order wasn't found on screen")
            return
        if cover["covered"] and _tag(cover["by"]) in FRAME_TAGS:
            self.record["not_clicked"] = "frame"  # the click would land in another document
            self._step("click", False, "a frame covers Place Order")
            return
        try:
            disabled = await main.locator(selector).first.is_disabled(timeout=self._timeout_s() * 1000)
        except PlaywrightError:
            disabled = False
        if disabled:
            self.record["not_clicked"] = "disabled"
            self.record["no_submit"] = True
            self._step("click", False, "Place Order is disabled")
            return
        if not await self._ready(page, "click"):
            return
        if await self._frame_at(page, point):  # a frame cover() can't name (one in a shadow root)
            self.record["not_clicked"] = "frame"
            self._step("click", False, "a frame covers Place Order")
            return
        click_timeout = self._timeout_s()
        if not gate.confirmed:  # read again, the last thing before the click
            self.record["guard"]["confirmed"] = False
            self.record["not_clicked"] = "guard"
            self._step("click", False, "the order guard isn't available")
            return
        try:
            await asyncio.wait_for(page.mouse.click(point[0], point[1]), click_timeout)
            self.record["clicked"] = True
        except (PlaywrightError, asyncio.TimeoutError) as exc:
            print(f"[checkout] Place Order click failed: {str(exc)[:200]}")
        await asyncio.sleep(max(0.0, min(CLICK_WAIT_S, self._left_s())))

        # 6. What the click sent: an order request among the requests the armed gate failed.
        failed = list(gate.failed_after_arm)
        self.record["order_request_failed"] = any(is_order_request(r, self.store_host) for r in failed)
        self.record["guard"]["blocked_after_arm"] = len(failed)
        if self.record["clicked"] and not self.record["order_request_failed"]:
            self.record["no_submit"] = True
        self._step("click", self.record["clicked"],
                   ("the order request was blocked" if self.record["order_request_failed"] else "no order request was sent")
                   if self.record["clicked"] else "the click failed")
        if self._left_s() > 0 and not page.is_closed():
            await self._snapshot(cdp, frame_id, "click")
