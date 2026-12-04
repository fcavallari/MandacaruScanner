"""The checkout test run's driver: from the store's cart to the loaded checkout page.

The engine runs it through ``LoadOptions(checkout=CheckoutDriver(...))`` (engine.py):

* ``prepare(ctx)`` runs before the context has a page. Through ``ctx.request`` (the context's
  cookies, the same launch-level egress proxy) it asks the Store API for the cheapest in-stock
  simple product, loads the classic add-to-cart URL **once**, reads the cart, and finds the
  checkout URL the way a shopper would: the cart page's "Proceed to checkout" link (localized
  stores translate the slug), else the survey's checkout URL, else ``<root>checkout/``. False
  means stop (``stopped`` set); the engine then never navigates.
* ``exercise(page, cdp, gate, frame_id)`` runs once the checkout page has settled, before the
  engine's analysis half. It recognises what landed: a bot check, a login form, a store that
  isn't open, or the classic or block checkout.

Every URL requested or navigated to must be on the store's site (``site_identity.on_site``, the
root's scheme port) and pass ``host_allowed``; a redirect is followed by hand, hop by hop, under
the same checks, and a cart link that leaves the site is never followed. The add-to-cart URL is
built here (never taken from the API) and never requested twice, not even through a redirect.

Everything the store returns is attacker input: bodies are read up to ``MAX_FETCH_BYTES`` (by
Content-Length) and searched over their first ``MAX_CHARS`` characters with bounded regexes, and
stored text is cut. DOM work goes through Playwright locators (its utility world), never the
page's main world, so the eval capture's seal stays valid and no main-world read of a card input
is ever made by the scanner. ``deadline`` is absolute ``time.monotonic()`` seconds, checked
before each step.
"""
import asyncio
import html as htmllib
import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from playwright.async_api import Error as PlaywrightError

from .challenge import looks_like_challenge
from .netguard import HostCheck, host_is_public
from .site_identity import on_site
from .woo import add_to_cart_url, cart_item_count, pick_product, products_query_url

STOP_REASONS: Dict[str, str] = {
    "no_product": "No purchasable product",
    "cart_empty": "The product couldn't be added to the cart",
    "login": "The checkout asks visitors to log in",
    "not_open": "The store isn't open to visitors",
    "challenge": "A bot check kept the check out",
    "no_checkout": "The checkout page didn't load",
    "deadline": "The check ran out of time",
}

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
_ANCHOR_RE = re.compile(r"<a\s[^<>]{0,4096}>", re.IGNORECASE)
_CLASS_ATTR_RE = re.compile(r"""\sclass\s{0,20}=\s{0,20}(?:"([^"]{0,1000})"|'([^']{0,1000})'|([^\s"'>]{1,1000}))""",
                            re.IGNORECASE)
_HREF_ATTR_RE = re.compile(r"""\shref\s{0,20}=\s{0,20}(?:"([^"]{0,2000})"|'([^']{0,2000})'|([^\s"'>]{1,2000}))""",
                           re.IGNORECASE)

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


def _title(html: str) -> str:
    match = _TITLE_RE.search((html or "")[:MAX_CHARS])
    return " ".join(htmllib.unescape(match.group(1)).split())[:200] if match else ""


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
        self.record: Dict[str, Any] = {
            "steps": [], "product": None, "kind": None, "methods": [], "filled": [],
            "card_last4": card[-4:] if isinstance(card, str) and len(card) >= 4 else None,
            "clicked": False, "order_request_failed": False, "stopped": None, "checkout_url": None,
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
        """Recognise the landing. The record says why the run stopped, or which checkout it is."""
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
        if path.rstrip("/").endswith("my-account") or await self._count(page, LOGIN_SELECTOR):
            self._stop("checkout", "login")
            return
        lowered = title.lower()
        if "coming soon" in lowered or "maintenance" in lowered or await self._count(page, NOT_OPEN_SELECTOR):
            self._stop("checkout", "not_open")
            return
        if not on_site(host, self.store_host):
            self._stop("checkout", "no_checkout", "the checkout left the store's site")
            return
        if not self._check_time("checkout"):
            return
        if await self._count(page, CLASSIC_SELECTOR):
            self.record["kind"] = "classic"
        elif await self._count(page, BLOCK_SELECTOR):
            self.record["kind"] = "block"
        else:
            self._stop("checkout", "no_checkout")
            return
        self._step("checkout", True, self.record["kind"])
