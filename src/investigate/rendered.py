"""Tool 3: /cart/ and /checkout/ as a shopper with an item in the cart receives them.

An injector rendered only on the checkout page, and only with something in the cart (an empty cart
is redirected to /cart/), is invisible to a crawl. ``fetch_rendered`` fills a cart in a fresh
anonymous session (``cartflow``), then fetches the raw HTML of the cart and checkout pages as a
browser navigation (browser User-Agent, ``Accept``, ``Sec-Fetch-*``, client hints), saving each
response with its SHA-256. Optionally it repeats the flow under other User-Agents and fetches the
checkout URL once more in a clean session (no cart), to see whether the injector is served
selectively.

``analyze_pages`` is the pure half: every inline script, handler and ``javascript:`` URL of each
page with its line and column, scored by ``heuristics.analyze``; the checkout's scripts that the
cart page doesn't have are marked ``checkout_only`` (a weak sign on its own, since WooCommerce
prints its own checkout scripts; it adds to the others). A finding names the URL, line and column,
the reasons, the decoded URLs and the saved page.

The fetch never submits anything: GET only, the add-to-cart URL once, ``rate_limit_s`` apart.
"""
import asyncio
import json
from typing import Any, Dict, Iterable, List, Optional, Sequence

from ..scanner.engine import MandacaruEngine
from ..scanner.netguard import HostCheck
from ..scanner.site_identity import host_of
from .cartflow import (DEFAULT_RATE_LIMIT_S, Fetched, SiteFetcher, fill_cart, navigation_headers, ua_for)
from .heuristics import analyze
from .report import LOW_SCORE, EvidenceStore, make_finding, sha256_hex
from .scripts import extract, normalized

CHECKOUT_ONLY_WEIGHT = 1


def _fingerprint(script: Dict[str, Any]) -> str:
    return sha256_hex(((script.get("src") or "") + "\0" + normalized(script["text"] if script["kind"] != "external" else ""))
                      .encode("utf-8", "replace"))


def analyze_pages(pages: Dict[str, Dict[str, Any]], site_host: Optional[str], allow: Iterable[str] = (),
                  variant: str = "desktop-chrome", min_score: int = LOW_SCORE) -> Dict[str, Any]:
    """``pages``: ``{"cart"|"checkout": {"url", "html", "evidence"?}}``. Returns ``findings``,
    ``scripts`` (per page: kind, line, column, src, fingerprint, score) and ``checkout_only``
    (fingerprints)."""
    allow = list(allow)
    extracted = {kind: extract(page.get("html") or "") for kind, page in pages.items()}
    cart_prints = {_fingerprint(s) for s in extracted.get("cart", [])}
    findings: List[Dict[str, Any]] = []
    listing: Dict[str, List[Dict[str, Any]]] = {}
    checkout_only: List[str] = []
    for kind, scripts in extracted.items():
        page = pages[kind]
        listing[kind] = []
        for script in scripts:
            print_ = _fingerprint(script)
            only = kind == "checkout" and "cart" in pages and print_ not in cart_prints
            if only:
                checkout_only.append(print_)
            code = script["text"] if script["kind"] != "external" else ""
            result = analyze(code, page_kind=kind, site_host=site_host, src=script.get("src"), allow=allow)
            reasons = list(result["reasons"])
            if only and result["score"] > 0:
                reasons.append({"id": "checkout_only", "weight": CHECKOUT_ONLY_WEIGHT,
                                "reason": "served on the checkout page and not on the cart page"})
            score = sum(r["weight"] for r in reasons)
            listing[kind].append({"kind": script["kind"], "line": script["line"], "column": script["column"],
                                  "src": script.get("src"), "fingerprint": print_, "score": score,
                                  "checkout_only": only})
            if score < min_score:
                continue
            findings.append(make_finding(
                "rendered_fetch",
                {"kind": "url", "url": page.get("url"), "line": script["line"], "column": script["column"],
                 "page": kind, "variant": variant},
                heuristics=reasons, encoded=code or script.get("src"), steps=[], decoded=code or script.get("src"),
                evidence=[e for e in [page.get("evidence")] if e],
                title="{} script on the {} page{}".format(script["kind"], kind, " (checkout only)" if only else ""),
                decoded_urls=result["decoded_urls"], hosts=result["hosts"], priority=kind, fingerprint=print_,
                checkout_only=only))
    return {"findings": findings, "scripts": listing, "checkout_only": checkout_only}


def _save(evidence: EvidenceStore, label: str, fetched: Optional[Fetched]) -> Optional[Dict[str, Any]]:
    if fetched is None:
        return None
    entry = evidence.save(label, fetched.body)
    entry["headers"] = evidence.save(label + "-headers", json.dumps(
        {"url": fetched.url, "status": fetched.status, "chain": fetched.chain, "headers": fetched.headers},
        indent=2))
    entry.update({"url": fetched.url, "status": fetched.status, "chain": fetched.chain,
                  "body_sha256": sha256_hex(fetched.body), "truncated": fetched.truncated})
    return entry


async def _variant(browser: Any, root: str, variant: str, host_allowed: HostCheck, evidence: EvidenceStore,
                   rate_limit_s: float, site_host: str, allow: Sequence[str]) -> Dict[str, Any]:
    ua = ua_for(variant, browser.version)
    ctx = await browser.new_context(user_agent=ua, service_workers="block")
    try:
        fetcher = SiteFetcher(root, host_allowed, rate_limit_s)
        cart = await fill_cart(ctx, fetcher, ua)
        pages: Dict[str, Dict[str, Any]] = {}
        out: Dict[str, Any] = {"variant": variant, "user_agent": ua, "cart_flow": {
            k: v for k, v in cart.items() if k != "cart"}, "requests": fetcher.log}
        if cart.get("cart") is not None:
            cart_page = cart["cart"]
            pages["cart"] = {"url": cart_page.url, "html": cart_page.text,
                             "evidence": _save(evidence, "{}-cart".format(variant), cart_page)}
        if cart.get("checkout_url"):
            checkout = await fetcher.get(ctx, cart["checkout_url"],
                                         navigation_headers(ua, cart.get("cart_url") or root, "same-origin"))
            if checkout is not None:
                pages["checkout"] = {"url": checkout.url, "html": checkout.text,
                                     "evidence": _save(evidence, "{}-checkout".format(variant), checkout)}
                out["checkout_status"] = checkout.status
                out["checkout_final_url"] = checkout.url
        out["analysis"] = analyze_pages(pages, site_host, allow, variant)
        out["pages"] = {k: v["evidence"] for k, v in pages.items()}
        return out
    finally:
        await ctx.close()


async def _clean_session(browser: Any, checkout_url: str, root: str, host_allowed: HostCheck,
                         evidence: EvidenceStore, rate_limit_s: float, site_host: str,
                         allow: Sequence[str]) -> Dict[str, Any]:
    ua = ua_for("desktop-chrome", browser.version)
    ctx = await browser.new_context(user_agent=ua, service_workers="block")
    try:
        fetcher = SiteFetcher(root, host_allowed, rate_limit_s)
        got = await fetcher.get(ctx, checkout_url, navigation_headers(ua))
        out: Dict[str, Any] = {"variant": "clean-session", "user_agent": ua, "requests": fetcher.log}
        if got is not None:
            out["checkout_status"] = got.status
            out["checkout_final_url"] = got.url
            out["redirected"] = got.url.rstrip("/") != checkout_url.rstrip("/")
            page = {"url": got.url, "html": got.text, "evidence": _save(evidence, "clean-checkout", got)}
            out["analysis"] = analyze_pages({"checkout": page}, site_host, allow, "clean-session")
            out["pages"] = {"checkout": page["evidence"]}
        return out
    finally:
        await ctx.close()


def selective_serving(variants: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """A finding when the flagged checkout scripts differ between variants that reached the checkout
    page (a clean session redirected to the cart never got one, which is how WooCommerce works)."""
    flagged = {}
    for v in variants:
        if v.get("redirected") or "checkout" not in (v.get("pages") or {}):
            continue
        prints = {f["fingerprint"] for f in v.get("analysis", {}).get("findings", []) if f["location"].get("page") == "checkout"}
        flagged[v["variant"]] = prints
    union = set().union(*flagged.values()) if flagged else set()
    if not union or all(p == union for p in flagged.values()):
        return None
    detail = {name: sorted(p) for name, p in flagged.items()}
    missing = [name for name, p in flagged.items() if p != union]
    return make_finding("rendered_fetch", {"kind": "url", "url": "(variants)", "page": "checkout"},
                        heuristics=[{"id": "selective_serving", "weight": 3,
                                     "reason": "flagged checkout scripts differ by visitor: missing for "
                                               + ", ".join(missing)}],
                        title="The checkout injector is served selectively", variants=detail)


async def fetch_rendered(root: str, evidence: Optional[EvidenceStore] = None, host_allowed: Optional[HostCheck] = None,
                         variants: Sequence[str] = ("desktop-chrome",), clean_session: bool = False,
                         rate_limit_s: float = DEFAULT_RATE_LIMIT_S, allow: Sequence[str] = (),
                         timeout_s: float = 240.0) -> Dict[str, Any]:
    """Tool 3: ``{"findings", "variants", "notes"}``."""
    evidence = evidence or EvidenceStore()
    engine = MandacaruEngine(host_allowed=host_allowed)
    site_host = host_of(root)
    results: List[Dict[str, Any]] = []
    notes: List[str] = []

    async def run() -> None:
        async with engine.browser_session() as (browser, _proxy):
            for variant in variants:
                results.append(await _variant(browser, root, variant, engine.host_allowed, evidence, rate_limit_s,
                                              site_host, allow))
            checkout_url = next((r["cart_flow"].get("checkout_url") for r in results
                                 if r.get("cart_flow", {}).get("checkout_url")), None)
            if clean_session and checkout_url:
                results.append(await _clean_session(browser, checkout_url, root, engine.host_allowed, evidence,
                                                    rate_limit_s, site_host, allow))
            elif clean_session:
                notes.append("clean session skipped: no checkout URL was found")

    await asyncio.wait_for(run(), timeout_s)
    findings = [f for r in results for f in r.get("analysis", {}).get("findings", [])]
    selective = selective_serving(results)
    if selective is not None:
        findings.append(selective)
    for r in results:
        if not r.get("cart_flow", {}).get("ok", True):
            notes.append("{}: cart flow stopped: {}".format(
                r["variant"], "; ".join(s["why"] or s["step"] for s in r["cart_flow"]["steps"] if not s["ok"])))
    return {"findings": findings, "variants": results, "notes": notes}
