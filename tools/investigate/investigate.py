#!/usr/bin/env python3
"""Investigation tools for obfuscated checkout-skimmer loaders (``src/investigate``).

Subcommands:
  search   Tool 1: find indicators (hosts, URLs, strings) in every encoding a loader hides them in,
           over a copy of the site's files (--files DIR) and/or a database export (--dump FILE).
  stored   Tools 2 and 6: decode and score the scripts stored in a database export (posts at
           every status and their revisions, postmeta, options, snippet tables), with attribution.
  fetch    Tool 3: fetch the cart and checkout pages with a real cart, save the raw responses,
           report inline scripts with line and column, and diff checkout against cart.
  capture  Tool 4: open the cart and checkout pages in a browser under CDP and record initiators,
           document bodies, WebSockets and their frames, runtime-built code and the chain.

Every subcommand writes report.json and summary.txt to --out, and its saved artefacts (named by
SHA-256, never with an .html or .js extension) to --out/evidence.

The scanner never runs what it reads: decoding is done on text, and pages run only inside the
sandboxed browser behind the egress proxy (only public hosts, unless --loopback-only). fetch and
capture add one product to the cart, never type into the checkout form, never submit it, and
abort any order request; requests to the site are paced by --rate-limit seconds.

Usage:
  python3 investigate.py search  --out OUT --indicator trivial-riscv.com [--indicator ...] [--files DIR] [--dump FILE]
  python3 investigate.py stored  --out OUT --dump FILE [--allow HOST ...] [--min-score N]
  python3 investigate.py fetch   --out OUT --site https://store.example/ [--variant iphone-safari ...] [--clean-session]
  python3 investigate.py capture --out OUT --site https://store.example/ [--no-cart]

Exit codes: 0 no finding of medium severity or above; 1 at least one; 2 bad use.
"""
import argparse
import asyncio
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]  # the `mandacaru` package directory
sys.path.insert(0, str(REPO.parent))

from mandacaru.src.investigate.cartflow import VARIANT_UAS  # noqa: E402
from mandacaru.src.investigate.dynamic import capture  # noqa: E402
from mandacaru.src.investigate.indicators import search_dump, search_files  # noqa: E402
from mandacaru.src.investigate.rendered import fetch_rendered  # noqa: E402
from mandacaru.src.investigate.report import EvidenceStore, write_report  # noqa: E402
from mandacaru.src.investigate.stored import scan_dump  # noqa: E402

LOOPBACK = ("localhost", "127.0.0.1")
NOT_AVAILABLE = (
    "Not covered: the scanner has no database, WP-CLI or filesystem access to a live site. "
    "search and stored work over exports (a copy of the files, a mysqldump or `wp db export` file)."
)


async def loopback_only(host: str) -> bool:
    """For a local testbed: localhost and 127.0.0.1 only."""
    return host in LOOPBACK


def site_root(value: str) -> str:
    parts = urlsplit(value.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise argparse.ArgumentTypeError("--site must be an http(s) URL, e.g. https://store.example/")
    path = parts.path if parts.path.endswith("/") else parts.path + "/"
    return "{}://{}{}".format(parts.scheme, parts.netloc, path)


def hosts(values: Optional[List[str]]) -> List[str]:
    out: List[str] = []
    for value in values or ():
        out.extend(h.strip().lower() for h in value.split(",") if h.strip())
    return out


def run_search(args: argparse.Namespace, evidence: EvidenceStore) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    if args.files:
        findings += search_files(args.files, args.indicator, evidence)
    if args.dump:
        findings += search_dump(args.dump, args.indicator, evidence)
    return {"findings": findings, "meta": {"indicators": args.indicator, "files": args.files, "dump": args.dump},
            "notes": [NOT_AVAILABLE]}


def run_stored(args: argparse.Namespace, evidence: EvidenceStore) -> Dict[str, Any]:
    findings, context = scan_dump(args.dump, evidence, hosts(args.allow), args.min_score)
    return {"findings": findings, "meta": {"dump": args.dump, "context": context}, "notes": [NOT_AVAILABLE]}


def run_fetch(args: argparse.Namespace, evidence: EvidenceStore) -> Dict[str, Any]:
    policy = loopback_only if args.loopback_only else None  # None: the engine's public-hosts-only policy
    result = asyncio.run(fetch_rendered(args.site, evidence, policy, variants=args.variant or ["desktop-chrome"],
                                        clean_session=args.clean_session, rate_limit_s=args.rate_limit,
                                        allow=hosts(args.allow)))
    return {"findings": result["findings"], "meta": {"site": args.site, "variants": result["variants"]},
            "notes": result.get("notes") or []}


def run_capture(args: argparse.Namespace, evidence: EvidenceStore) -> Dict[str, Any]:
    policy = loopback_only if args.loopback_only else None
    result = asyncio.run(capture(args.site, evidence, policy, allow=hosts(args.allow), rate_limit_s=args.rate_limit,
                                 with_cart=not args.no_cart))
    return {"findings": result["findings"],
            "meta": {"site": args.site, "cart_flow": result.get("cart_flow"), "pages": result.get("pages")},
            "notes": result.get("notes") or []}


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = top.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--out", required=True, help="output directory (report.json, summary.txt, evidence/)")
        p.add_argument("--allow", action="append", help="extra trusted hosts, comma-separated (repeatable)")

    search = sub.add_parser("search", help="tool 1: encoding-aware indicator search")
    common(search)
    search.add_argument("--indicator", action="append", required=True, help="a host, URL or string (4+ characters)")
    search.add_argument("--files", help="a copy of the site's files")
    search.add_argument("--dump", help="a database export (mysqldump / wp db export)")

    stored = sub.add_parser("stored", help="tools 2 and 6: stored scripts with attribution")
    common(stored)
    stored.add_argument("--dump", required=True, help="a database export (mysqldump / wp db export)")
    stored.add_argument("--min-score", type=int, default=2, help="lowest score reported (default 2, low)")

    for name, help_text in (("fetch", "tool 3: rendered pages with a real cart"),
                            ("capture", "tool 4: CDP capture of the cart and checkout")):
        p = sub.add_parser(name, help=help_text)
        common(p)
        p.add_argument("--site", required=True, type=site_root, help="the store's root URL")
        p.add_argument("--rate-limit", type=float, default=1.0, help="seconds between requests to the site")
        p.add_argument("--loopback-only", action="store_true", help="local testbed: allow only localhost/127.0.0.1")
        if name == "fetch":
            p.add_argument("--variant", action="append", choices=sorted(VARIANT_UAS),
                           help="visitor variant (repeatable; default desktop-chrome)")
            p.add_argument("--clean-session", action="store_true",
                           help="also load the checkout in a fresh session with no cart")
        else:
            p.add_argument("--no-cart", action="store_true", help="don't add a product (the checkout may redirect)")
    return top


def main(argv: Optional[List[str]] = None) -> int:
    cli = parser()
    args = cli.parse_args(argv)
    if args.command == "search" and not args.files and not args.dump:
        cli.error("search needs --files DIR and/or --dump FILE")  # exits 2
    if args.command == "search" and any(len(i) < 4 for i in args.indicator):
        cli.error("each --indicator needs at least 4 characters")
    out = os.path.abspath(args.out)
    evidence = EvidenceStore(os.path.join(out, "evidence"))
    runner = {"search": run_search, "stored": run_stored, "fetch": run_fetch, "capture": run_capture}[args.command]
    result = runner(args, evidence)
    meta = dict(result["meta"], command=args.command)
    paths = write_report(out, result["findings"], meta, title="Investigation: " + args.command, notes=result["notes"])
    with open(paths["summary"], encoding="utf-8") as handle:
        print(handle.read())
    print("report: {}\nsummary: {}".format(paths["json"], paths["summary"]))
    serious = [f for f in result["findings"] if f.get("severity") in ("high", "medium")]
    return 1 if serious else 0


if __name__ == "__main__":
    sys.exit(main())
