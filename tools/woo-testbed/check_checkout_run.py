#!/usr/bin/env python3
"""Live check of the site survey's checkout test run against this testbed.

Runs ``SiteScanner(engine).scan(store, checkout=True)`` with an egress policy that allows only
``localhost`` and ``127.0.0.1`` (the store and the collector), prints the report's Checkout
section and its checkout findings, and checks WooCommerce's orders before and after the run
through the compose project's wp-cli. Any new order, of any status, or any change to an existing
one fails the run (exit 3) and stops a matrix at once.

Usage:
  python3 check_checkout_run.py [--store URL] [--checkout block|classic] [--skimmer off|blur|fakeform|xor|self]
  python3 check_checkout_run.py --matrix        # every checkout x skimmer pair (10 runs)

--checkout and --skimmer are applied with ./toggle.sh before the run (classic is
`toggle.sh checkout classic-in-place`: /checkout/ itself holds the classic checkout, since the run
lands on /checkout/); leave one out (and its env
variable unset) to keep the store's current setting. Env: STORE_URL (http://localhost:8188/),
CHECKOUT_FLAVOUR, SKIMMER, BROWSER_CHANNEL (as the engine reads it: chromium, chrome, ...).
Each run's JSON (the checkout section, the checkout findings, the full report and the order
snapshots) is written to out/checkout-run/ (git-ignored), or to --out.

Exit codes: 0 every run kept the orders unchanged; 3 an order was created or changed (also when
the run itself crashed: the orders are always read again after it); 4 wp-cli failed, so the orders
couldn't be checked; 2 bad use. A run that crashes with the orders unchanged re-raises its error.
"""
import argparse
import asyncio
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]  # the `mandacaru` package directory
sys.path.insert(0, str(REPO.parent))

from mandacaru.src.scanner.artifacts import ArtifactManager  # noqa: E402
from mandacaru.src.scanner.card_match import TEST_CARDS  # noqa: E402
from mandacaru.src.scanner.engine import MandacaruEngine  # noqa: E402
from mandacaru.src.scanner.site_engine import SiteScanner  # noqa: E402
from mandacaru.src.scanner.site_findings import CHECKOUT_KINDS  # noqa: E402

PROJECT = "mandacaru-woo-testbed"
LOOPBACK = ("localhost", "127.0.0.1")
FLAVOURS = ("block", "classic")
SKIMMERS = ("off", "blur", "fakeform", "xor", "self")
# The run lands on /checkout/, so the classic flavour must be on that page itself.
TOGGLE_CHECKOUT = {"block": "block", "classic": "classic-in-place"}
OUT = HERE / "out" / "checkout-run"
COLLECTOR_STATS = f"http://127.0.0.1:{os.environ.get('COLLECTOR_PORT', '8199')}/__stats"


async def loopback_only(host: str) -> bool:
    """The run's egress policy: the store (localhost) and the collector (127.0.0.1), nothing else."""
    return host in LOOPBACK


class WpCliError(RuntimeError):
    """wp-cli failed: the orders couldn't be read."""


class OrdersChanged(Exception):
    """The orders differ before and after a run (``result`` holds both snapshots)."""

    def __init__(self, result: dict, error: "BaseException | None" = None):
        super().__init__("orders changed")
        self.result, self.error = result, error


def wp(*args: str) -> str:
    try:
        out = subprocess.run(["docker", "compose", "-p", PROJECT, "run", "--rm", "-T", "wpcli", *args],
                             cwd=HERE, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.SubprocessError) as exc:
        raise WpCliError(f"wp {' '.join(args)} failed: {exc!r}"[:600]) from exc
    if out.returncode != 0:
        raise WpCliError(f"wp {' '.join(args)} failed: {out.stderr.strip()[-500:]}")
    return out.stdout.strip()


ORDER_ROWS_PHP = ('global $wpdb; echo wp_json_encode($wpdb->get_results("SELECT ID, post_type, post_status, '
                  'post_modified_gmt FROM {$wpdb->posts} WHERE post_type LIKE \'shop_order%\' ORDER BY ID", ARRAY_A));')


def orders() -> dict:
    """Every order WooCommerce has: wp-cli's order list by status (any, checkout-draft, trash; 100 a
    page, more than the testbed ever has) and the order rows themselves (the store keeps orders in
    the posts table: no HPOS table exists), with their modification times."""
    snap = {}
    for status in ("any", "checkout-draft", "trash"):
        rows = json.loads(wp("wc", "shop_order", "list", f"--status={status}", "--per_page=100", "--user=admin",
                             "--fields=id,status,date_modified_gmt", "--format=json") or "[]")
        snap[status] = sorted(([r["id"], r["status"], r["date_modified_gmt"]] for r in rows), key=lambda r: r[0])
    snap["rows"] = json.loads(wp("eval", ORDER_ROWS_PHP) or "[]")
    counts = {}
    for row in snap["rows"]:
        counts[row["post_status"]] = counts.get(row["post_status"], 0) + 1
    snap["counts"] = counts
    return snap


def collector_logged() -> int:
    try:
        with urllib.request.urlopen(COLLECTOR_STATS, timeout=5) as r:
            return int(json.load(r).get("logged", -1))
    except (OSError, ValueError):
        return -1


def toggle(*args: str) -> None:
    subprocess.run([str(HERE / "toggle.sh"), *args], cwd=HERE, check=True, capture_output=True, timeout=180)


async def browser_version() -> str:
    from playwright.async_api import async_playwright
    channel = os.environ.get("BROWSER_CHANNEL", "").strip()
    async with async_playwright() as p:
        browser = await p.chromium.launch(**({"channel": channel} if channel else {}))
        try:
            return f"{browser.version} ({channel or 'bundled chromium'})"
        finally:
            await browser.close()


def checkout_findings(report: dict) -> list:
    return [dict(f, block=b.get("location")) for b in report.get("blocks") or []
            for f in b.get("findings") or [] if f.get("kind") in CHECKOUT_KINDS]


def show(section: dict, findings: list) -> None:
    record = section.get("record") or {}
    print("== Checkout section")
    print(f"  state: {section.get('state')}  reason: {section.get('reason')}  version: {section.get('version')}")
    print(f"  conditions: {json.dumps(section.get('conditions'))}")
    for key in ("methods", "method", "filled", "clicked", "order_request_failed", "not_clicked", "no_submit",
                "guard", "card_typed", "stopped", "checkout_url"):
        print(f"  record.{key}: {json.dumps(record.get(key))}")
    for step in record.get("steps") or []:
        print(f"  step: {json.dumps(step)}")
    print(f"  blocked_requests: {section.get('blocked_requests')}  scripts: {len(section.get('scripts') or [])}"
          f" (+{section.get('scripts_more')})")
    for note in section.get("notes") or []:
        print(f"  note: {note}")
    print(f"  summary: {section.get('summary')}")
    print(f"== Checkout findings ({len(findings)})")
    for f in findings:
        print(f"  [{f.get('severity')}] {f.get('kind')}: {f.get('message')}  @ {f.get('block')}")


async def one_run(store: str, flavour: str, skimmer: str, card: str, out_dir: Path) -> dict:
    if flavour:
        toggle("checkout", TOGGLE_CHECKOUT[flavour])
    if skimmer:
        toggle("skimmer", skimmer)
    channel = os.environ.get("BROWSER_CHANNEL", "").strip() or "bundled"
    label = f"{flavour or 'current'}-{skimmer or 'current'}-{channel}"
    print(f"\n######## {label}  (card ending {card[-4:]})")
    version = await browser_version()
    before = orders()
    logged_before = collector_logged()
    task_id = f"checkout-{label}-{int(time.time())}"
    engine = MandacaruEngine(task_id=task_id, timeout_ms=30000, host_allowed=loopback_only)
    engine.artifacts = ArtifactManager(base_dir=str(out_dir / "artifacts"))
    started = time.monotonic()
    try:
        outcome = await SiteScanner(engine).scan(store, checkout=True, checkout_card=card)
    except BaseException as exc:
        # The no-order check matters most on a run that crashed: read the orders again first.
        after = orders()
        if any(before[k] != after[k] for k in ("any", "checkout-draft", "trash", "rows")):
            raise OrdersChanged({"label": label, "orders_before_full": before, "orders_after_full": after},
                                exc) from exc
        print(f"== The run raised {exc!r:.300}; the orders are unchanged: {after['counts']}")
        raise
    took = round(time.monotonic() - started, 1)
    after = orders()
    logged_after = collector_logged()
    report = outcome.report
    section = report.get("checkout") or {}
    findings = checkout_findings(report)
    show(section, findings)
    unchanged = {k: before[k] == after[k] for k in ("any", "checkout-draft", "trash", "rows")}
    print(f"== Orders  before: {before['counts']}  after: {after['counts']}  unchanged: {unchanged}")
    print(f"== Collector lines logged during the run: {logged_after - logged_before}  ({took} s, {version})")
    record = section.get("record") or {}
    result = {
        "label": label, "flavour": flavour, "skimmer": skimmer, "browser": version, "card_last4": card[-4:],
        "seconds": took, "state": section.get("state"), "findings": [f.get("kind") for f in findings],
        "severities": [f.get("severity") for f in findings], "clicked": record.get("clicked"),
        "order_request_failed": record.get("order_request_failed"), "not_clicked": record.get("not_clicked"),
        "orders_before": before["counts"], "orders_after": after["counts"], "orders_unchanged": all(unchanged.values()),
        "collector_logged": logged_after - logged_before,
        "section": section, "checkout_findings": findings, "orders_before_full": before, "orders_after_full": after,
        "report": report, "final_url": outcome.final_url, "raw_error": outcome.raw_error,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{label}.json").write_text(json.dumps(result, indent=1, default=str))
    return result


def row(r: dict) -> str:
    return (f"| {r['skimmer']} | {r['flavour']} | {r['browser']} | {', '.join(r['findings']) or 'none'} | "
            f"{r['clicked']} | {r['order_request_failed']} | {r['orders_before']} -> {r['orders_after']} |")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--store", default=os.environ.get("STORE_URL", "http://localhost:8188/"))
    ap.add_argument("--checkout", choices=FLAVOURS, default=os.environ.get("CHECKOUT_FLAVOUR") or None)
    ap.add_argument("--skimmer", choices=SKIMMERS, default=os.environ.get("SKIMMER") or None)
    ap.add_argument("--card", choices=TEST_CARDS, default=None, help="a published test number (default: rotated)")
    ap.add_argument("--matrix", action="store_true", help="every checkout x skimmer pair, in turn")
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()
    host = (urlsplit(args.store).hostname or "").lower()
    if host not in LOOPBACK:
        print(f"refusing {args.store!r}: this script only runs against the local testbed ({', '.join(LOOPBACK)})")
        return 2
    pairs = [(f, s) for f in FLAVOURS for s in SKIMMERS] if args.matrix else [(args.checkout, args.skimmer)]
    results = []
    for i, (flavour, skimmer) in enumerate(pairs):
        card = args.card or TEST_CARDS[i % len(TEST_CARDS)]
        try:
            r = asyncio.run(one_run(args.store, flavour, skimmer, card, Path(args.out)))
        except OrdersChanged as changed:
            r = dict(changed.result, orders_unchanged=False)
            print(f"\n!!! The run crashed ({changed.error!r:.300}) and the orders changed.")
        except WpCliError as exc:
            print(f"\n!!! wp-cli failed, so the orders couldn't be checked: {exc}")
            return 4
        results.append(r)
        if not r["orders_unchanged"]:
            print("\n!!! ORDERS CHANGED: stopping. Before / after:")
            print(json.dumps(r["orders_before_full"], indent=1))
            print(json.dumps(r["orders_after_full"], indent=1))
            return 3
    print("\n| skimmer | checkout | browser | checkout findings | clicked | order_request_failed | orders before -> after |")
    print("|---|---|---|---|---|---|---|")
    for r in results:
        print(row(r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
