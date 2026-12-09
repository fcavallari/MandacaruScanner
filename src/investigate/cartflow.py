"""An anonymous shopper's cart, for tools 3 and 4: one in-stock product added once, then the cart
and checkout pages fetched as a browser navigation fetches them.

Everything goes through a Playwright ``BrowserContext.request`` of a browser launched by
``MandacaruEngine.browser_session()``, so the scanner's egress proxy and policy apply and the
cookies are the context's (tool 4 then opens pages in the same context, with the same cart).

Like the checkout run's driver (``scanner/checkout_check.py``), and with its helpers: every URL
must be on the store's site, at the root's port, and pass ``host_allowed``; redirects are followed
by hand, hop by hop, under the same checks; the add-to-cart URL is built here (``woo.add_to_cart_url``)
and requested exactly once, never through a redirect. Nothing else that changes state is sent: no
form is submitted and no order route is touched. Requests are at least ``rate_limit_s`` apart.
Bodies are read up to ``MAX_FETCH_BYTES``.
"""
import asyncio
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from playwright.async_api import Error as PlaywrightError

from ..scanner.checkout_check import anchor_hrefs, cart_url_param, wc_settings_checkout_url
from ..scanner.netguard import HostCheck, host_is_public
from ..scanner.site_identity import host_of, on_site
from ..scanner.woo import add_to_cart_url, cart_item_count, pick_product, products_query_url

MAX_FETCH_BYTES = 8_000_000
MAX_REDIRECTS = 5
REQUEST_TIMEOUT_MS = 20_000
DEFAULT_RATE_LIMIT_S = 1.0

DESKTOP_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/{major}.0.0.0 Safari/537.36")
VARIANT_UAS = {
    "desktop-chrome": DESKTOP_UA,
    "iphone-safari": ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 "
                      "(KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"),
    "android-chrome": ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/{major}.0.0.0 Mobile Safari/537.36"),
}


def ua_for(variant: str, browser_version: str) -> str:
    major = (browser_version or "").split(".")[0]
    return VARIANT_UAS.get(variant, DESKTOP_UA).replace("{major}", major if major.isdigit() else "142")


def navigation_headers(user_agent: str, referer: Optional[str] = None, site: str = "none") -> Dict[str, str]:
    """The headers Chrome sends for a top-level navigation the user started."""
    mobile = "Mobile" in user_agent
    platform = '"Android"' if "Android" in user_agent else ('"Windows"' if "Windows" in user_agent else '"macOS"')
    headers = {
        "User-Agent": user_agent,
        "Accept": ("text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,"
                   "*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"),
        "Accept-Language": "en-US,en;q=0.9",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": site,
        "Sec-Fetch-User": "?1",
    }
    if "Chrome/" in user_agent:
        major = user_agent.split("Chrome/", 1)[1].split(".", 1)[0]
        headers.update({"sec-ch-ua": '"Chromium";v="{0}", "Google Chrome";v="{0}", "Not/A)Brand";v="99"'.format(major),
                        "sec-ch-ua-mobile": "?1" if mobile else "?0", "sec-ch-ua-platform": platform})
    if referer:
        headers["Referer"] = referer
    return headers


def api_headers(user_agent: str, referer: str) -> Dict[str, str]:
    return {"User-Agent": user_agent, "Accept": "application/json, */*;q=0.1", "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin", "Referer": referer}


@dataclass
class Fetched:
    url: str                      # the final URL after on-site redirects
    status: int
    headers: Dict[str, str]
    body: bytes
    chain: List[Tuple[str, int]] = field(default_factory=list)  # every hop: (url, status)
    truncated: bool = False

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


def _port(parts) -> Optional[int]:
    try:
        port = parts.port
    except ValueError:
        return None
    return port if port is not None else {"http": 80, "https": 443}.get(parts.scheme.lower())


class SiteFetcher:
    def __init__(self, root: str, host_allowed: Optional[HostCheck] = None,
                 rate_limit_s: float = DEFAULT_RATE_LIMIT_S) -> None:
        self.root = root if root.endswith("/") else root + "/"
        self.store_host = host_of(self.root)
        self.host_allowed = host_allowed or host_is_public
        self.rate_limit_s = rate_limit_s
        self._root_port = _port(urlsplit(self.root))
        self._last = 0.0
        self.added_to_cart = 0
        self.log: List[Dict[str, Any]] = []

    async def allowed(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        host = parts.hostname or ""
        if parts.scheme.lower() not in ("http", "https") or not host:
            return False
        if not on_site(host, self.store_host) or _port(parts) != self._root_port:
            return False
        try:
            return bool(await self.host_allowed(host))
        except Exception:  # a failed check blocks
            return False

    async def _pace(self) -> None:
        wait = self._last + self.rate_limit_s - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        self._last = time.monotonic()

    async def get(self, ctx: Any, url: str, headers: Dict[str, str], add_to_cart: bool = False) -> Optional[Fetched]:
        """GET ``url`` following on-site redirects by hand; None when a URL isn't allowed or the
        request failed. Only ``add_to_cart=True`` may request an add-to-cart URL, and only once."""
        chain: List[Tuple[str, int]] = []
        for hop in range(MAX_REDIRECTS + 1):
            if not await self.allowed(url):
                self.log.append({"url": url[:300], "skipped": "not allowed"})
                return None
            if "add-to-cart" in url.lower() and (hop or not add_to_cart or self.added_to_cart):
                self.log.append({"url": url[:300], "skipped": "add-to-cart only once"})
                return None
            if add_to_cart and not hop:
                self.added_to_cart += 1
            await self._pace()
            try:
                resp = await ctx.request.get(url, headers=headers, max_redirects=0, timeout=REQUEST_TIMEOUT_MS)
            except PlaywrightError as exc:
                self.log.append({"url": url[:300], "error": str(exc)[:200]})
                return None
            try:
                status = resp.status
                chain.append((url, status))
                self.log.append({"url": url[:300], "status": status})
                response_headers = {k.lower(): v for k, v in resp.headers.items()}
                if 300 <= status < 400 and response_headers.get("location"):
                    url = urljoin(url, response_headers["location"].strip())
                    continue
                try:
                    length = int(response_headers.get("content-length") or 0)
                except ValueError:
                    length = 0
                if length > MAX_FETCH_BYTES:
                    return Fetched(url, status, response_headers, b"", chain, truncated=True)
                body = await resp.body()
                return Fetched(url, status, response_headers, body[:MAX_FETCH_BYTES], chain,
                               truncated=len(body) > MAX_FETCH_BYTES)
            except PlaywrightError as exc:
                self.log.append({"url": url[:300], "error": str(exc)[:200]})
                return None
            finally:
                try:
                    await resp.dispose()
                except PlaywrightError:
                    pass
        return None

    async def first_allowed(self, candidates: List[Optional[str]], base: str) -> Optional[str]:
        for candidate in candidates:
            if isinstance(candidate, str) and candidate.strip():
                url = urljoin(base, candidate.strip())
                if await self.allowed(url) and "add-to-cart" not in url.lower():
                    return url
        return None


async def fill_cart(ctx: Any, fetcher: SiteFetcher, user_agent: str) -> Dict[str, Any]:
    """Product, add to cart (once), cart count, cart URL and checkout URL. Returns a record with
    ``ok``, ``steps``, ``product``, ``cart_items``, ``cart_url``, ``checkout_url`` and the cart page
    (``cart``, a ``Fetched``) when it was read."""
    record: Dict[str, Any] = {"ok": False, "steps": [], "product": None, "cart_items": 0,
                              "cart_url": None, "checkout_url": None, "cart": None}
    root = fetcher.root

    def step(name: str, ok: bool, why: str = "") -> None:
        record["steps"].append({"step": name, "ok": ok, "why": why[:200]})

    products = await fetcher.get(ctx, products_query_url(root), api_headers(user_agent, root))
    try:
        listing = json.loads(products.text) if products is not None and 200 <= products.status < 300 else None
    except ValueError:
        listing = None
    product = pick_product(listing)
    if product is None:
        step("product", False, "no in-stock simple product from the Store API")
        return record
    record["product"] = {"id": product["id"], "name": product["name"][:100], "price": product["price"][:60]}
    step("product", True)

    added = await fetcher.get(ctx, add_to_cart_url(root, product["id"]), navigation_headers(user_agent, root, "same-origin"),
                              add_to_cart=True)
    cart_json = await fetcher.get(ctx, urljoin(root, "wp-json/wc/store/v1/cart"), api_headers(user_agent, root))
    try:
        record["cart_items"] = cart_item_count(json.loads(cart_json.text)) if cart_json is not None else 0
    except ValueError:
        record["cart_items"] = 0
    if not record["cart_items"]:
        step("cart", False, "the cart is empty after adding the product")
        return record
    step("cart", True)

    added_html = added.text if added is not None else ""
    base = added.url if added is not None else root
    cart_url = await fetcher.first_allowed([cart_url_param(added_html)] + anchor_hrefs(added_html, ("wc-forward",))
                                           + ["cart/"], base)
    record["cart_url"] = cart_url
    links: List[Optional[str]] = []
    if cart_url is not None:
        cart = await fetcher.get(ctx, cart_url, navigation_headers(user_agent, base, "same-origin"))
        record["cart"] = cart
        if cart is not None and 200 <= cart.status < 300:
            links = list(anchor_hrefs(cart.text, ("checkout-button", "wc-block-cart__submit-button")))
            links.append(wc_settings_checkout_url(cart.text))
    checkout = (await fetcher.first_allowed(links, record["cart_url"] or root)
                or await fetcher.first_allowed(["checkout/"], root))
    if checkout is None:
        step("checkout", False, "no checkout URL on the store's site")
        return record
    record["checkout_url"] = checkout
    step("checkout", True)
    record["ok"] = True
    return record
