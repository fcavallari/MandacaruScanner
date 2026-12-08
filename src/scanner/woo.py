"""WooCommerce detection, version and the checkout page's URL, for the site survey, plus the
product and cart helpers of the checkout run.

Pure: no I/O. The input is attacker-controlled, so only the first ``MAX_CHARS`` characters are
read and every regex is bounded and cannot backtrack across the document.
"""
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

from .site_identity import on_site

MAX_CHARS = 2_000_000

# The checkout run needs a WooCommerce this new (it relies on behaviour of the Store API and the
# classic add-to-cart URL as of 10.8.0), so an older or unreadable version skips it.
MIN_CHECKOUT_VERSION = (10, 8, 0)
# Longest text kept from a product the Store API returns (the response is attacker-controlled).
MAX_PRODUCT_TEXT = 300

# Substrings that only a WooCommerce page carries (searched in the lower-cased text).
_MARKERS = ("/wp-content/plugins/woocommerce/", "woocommerce_params", "wc_add_to_cart_params", "wc-block-")

# A class attribute's value: at most 1 000 characters and no '<' or '>', so an unterminated
# value is abandoned after 1 000 characters and the scan moves on to the next ``class=``.
_CLASS_RE = re.compile(r"""\bclass\s{0,20}=\s{0,20}(?:"([^"<>]{0,1000})"|'([^'<>]{0,1000})')""")
_WORD_RE = re.compile(r"\bwoocommerce\b")


def looks_like_woocommerce(html: Optional[str]) -> bool:
    """True when the markup carries a WooCommerce marker: the plugin's path, one of its script
    variables, a ``wc-block-`` class, or a ``class`` attribute containing the word ``woocommerce``."""
    if not isinstance(html, str) or not html:
        return False
    text = html[:MAX_CHARS].lower()
    if any(marker in text for marker in _MARKERS):
        return True
    for match in _CLASS_RE.finditer(text):
        if _WORD_RE.search(match.group(1) or match.group(2) or ""):
            return True
    return False


def _netloc(host: str, port: Optional[int]) -> str:
    host = "[{}]".format(host) if ":" in host else host
    return host if port is None else "{}:{}".format(host, port)


def checkout_url(links: List[str], site_host: str, root: str) -> str:
    """The store's checkout page: the first on-site link whose last non-empty path segment is
    ``checkout`` (fragment and query dropped, a www/apex twin rewritten to ``site_host``), else
    ``checkout/`` under ``root``."""
    site = (site_host or "").strip("[]").lower()
    for link in links or []:
        if not isinstance(link, str):
            continue
        try:
            parts = urlsplit(link)
            port = parts.port
        except ValueError:
            continue
        host = (parts.hostname or "").lower()
        if parts.scheme.lower() not in ("http", "https") or not host or not on_site(host, site):
            continue
        segments = [s for s in parts.path.split("/") if s]
        if segments and segments[-1].lower() == "checkout":
            return urlunsplit((parts.scheme.lower(), _netloc(site, port), parts.path, "", ""))
    return urljoin(root, "checkout/")


# A version is ``<d>.<d>`` or ``<d>.<d>.<d>`` of at most 4 digits each, and nothing version-like
# after it: ``2.7.0-wc.10.8.2`` (a library bundled in the plugin, with its own version first),
# ``10.8.2.1`` and ``wc-10.8.2`` are not readings of the plugin's own version.
_VERSION = r"(?P<major>\d{1,4})\.(?P<minor>\d{1,4})(?:\.(?P<patch>\d{1,4}))?(?![\w.-])"
# ``<meta name="generator" content="WooCommerce 10.8.2" />``: the whole content value is matched,
# closed by the quote that opened it, so prose in some other tag's content ("WooCommerce 10.9.0
# is out") is not a reading.
_GENERATOR_RE = re.compile(
    r"""\bcontent\s{0,20}=\s{0,20}(?P<q>["'])WooCommerce\s{1,5}""" + _VERSION + r"""\s{0,5}(?P=q)""",
    re.IGNORECASE)
# One of the core plugin's own scripts or stylesheets (``/plugins/woocommerce/`` with its closing
# slash, so an extension such as ``woocommerce-gateway-stripe`` does not count; then
# ``assets/js/frontend/`` or ``assets/css/``) with ``ver=<version>`` in its query. The libraries
# WooCommerce bundles sit in other directories and some carry their own bare version
# (``assets/js/accounting/accounting.min.js?ver=0.4.2``), which the lowest-reading rule would take
# for the plugin's. The rest of the path has no ``..`` (no walking back out of the directory) and
# no ``?``; path and query are at most 300 characters with no quote, space or angle bracket, so a
# match never runs on.
_ASSET_RE = re.compile(
    r"""/plugins/woocommerce/assets/(?:js/frontend|css)/(?:(?!\.\.)[^\s"'<>?]){0,200}\?"""
    r"""[^\s"'<>]{0,100}?(?<=[?&;])ver=""" + _VERSION, re.IGNORECASE)

# A core file on Jetpack's asset CDN, ``//c0.wp.com/p/woocommerce/<version>/...``: the version is a
# path segment and there is no ``ver=`` query. The host is a whole name (after a ``/``, not the
# tail of ``xc0.wp.com``), the slug has its closing slash (``woocommerce-payments`` is an
# extension), and the version is its own (``11.3.1-rc.1`` and ``trunk`` are not readings). A store
# on that CDN often prints no generator tag, and the block assets it still serves itself carry a
# content hash for ``ver=`` (wholyme.com, 2026-12-08). An optimizer that mirrors the file keeps the
# CDN's host and path inside its own URL (NitroPack: ``.../optimized/rev-cd82ad8/c0.wp.com/p/
# woocommerce/11.3.1/...``, myhousesportsgear.com), so one ``/`` before the host is enough.
_CDN_RE = re.compile(r"(?<=/)c0\.wp\.com/p/woocommerce/" + _VERSION + r"/", re.IGNORECASE)


def _lowest(pattern: "re.Pattern[str]", text: str, source: str,
            best: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """The lowest reading of ``pattern`` in ``text``, or ``best`` when that one is no higher."""
    for match in pattern.finditer(text):
        major, minor, patch = match.group("major", "minor", "patch")
        parts = [int(major), int(minor), int(patch or 0)]
        if best is None or parts < best["parts"]:
            best = {"version": ".".join(g for g in (major, minor, patch) if g is not None), "parts": parts,
                    "source": source}
    return best


def woocommerce_version(html: Optional[str]) -> Optional[dict]:
    """The WooCommerce version the served HTML states, ``{"version", "parts", "source"}`` (``parts``
    is always three ints), or None. A ``generator`` tag beats a core file's URL, which states the
    version as a ``ver=`` query (``asset``) or as the path segment of Jetpack's CDN (``cdn``); the
    lowest reading wins, among generator tags or else among both kinds of URL, so a page that
    carries more than one can't claim a newer version than its oldest statement."""
    if not isinstance(html, str) or not html:
        return None
    text = html[:MAX_CHARS]
    return _lowest(_GENERATOR_RE, text, "generator") or _lowest(_CDN_RE, text, "cdn", _lowest(_ASSET_RE, text, "asset"))


def version_allows_checkout(found: Optional[dict]) -> Tuple[bool, Optional[str]]:
    """Whether the checkout run may go ahead for ``woocommerce_version``'s result, and if not why:
    ``"no_version"`` (nothing readable) or ``"old_version"`` (below ``MIN_CHECKOUT_VERSION``)."""
    parts = found.get("parts") if isinstance(found, dict) else None
    if not (isinstance(parts, (list, tuple)) and len(parts) == 3
            and all(isinstance(p, int) and not isinstance(p, bool) for p in parts)):
        return False, "no_version"
    if tuple(parts) < MIN_CHECKOUT_VERSION:
        return False, "old_version"
    return True, None


def products_query_url(root: str) -> str:
    """The Store API query for the cheapest in-stock simple products, under the site root (ends in ``/``)."""
    return urljoin(root, "wp-json/wc/store/v1/products?type=simple&stock_status=instock&orderby=price&order=asc")


def _text(value: Any) -> str:
    return value[:MAX_PRODUCT_TEXT] if isinstance(value, str) else ""


def pick_product(products: Any) -> Optional[dict]:
    """The first product in the Store API's answer that is in stock and purchasable (the query
    orders by price, so that is the cheapest): ``{"id", "name", "price"}``, or None when the answer
    is not a list or holds none. Everything in it is attacker-controlled: the id must be an int,
    the name and price are strings cut to ``MAX_PRODUCT_TEXT``."""
    if not isinstance(products, list):
        return None
    for item in products:
        if not isinstance(item, dict):
            continue
        product_id = item.get("id")
        if (item.get("is_in_stock") is not True or item.get("is_purchasable") is not True
                or not isinstance(product_id, int) or isinstance(product_id, bool)):
            continue
        prices = item.get("prices")
        return {"id": product_id, "name": _text(item.get("name")),
                "price": _text(prices.get("price")) if isinstance(prices, dict) else ""}
    return None


def add_to_cart_url(root: str, product_id: int) -> str:
    """The classic add-to-cart URL under the site root, built here and never taken from the API."""
    return urljoin(root, "?add-to-cart={}".format(int(product_id)))


def cart_item_count(cart: Any) -> int:
    """``items_count`` of a Store API cart, 0 when it is missing or not a non-negative int."""
    count = cart.get("items_count") if isinstance(cart, dict) else None
    return count if isinstance(count, int) and not isinstance(count, bool) and count >= 0 else 0
