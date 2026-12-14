"""Manage the QR proxy's allow and block lists.

    python -m mandacaru.src.proxy.cli allow <email|sub>
    python -m mandacaru.src.proxy.cli remove <email|sub>     # drop an allow entry
    python -m mandacaru.src.proxy.cli block <email|sub>
    python -m mandacaru.src.proxy.cli unblock <email|sub>    # drop a block entry
    python -m mandacaru.src.proxy.cli list

Reads `PROXY_DATABASE_URL`. Emails are stored lowercased.
"""
import argparse
import sys
from typing import List, Optional

from . import store
from .config import load_settings

_ACTIONS = {
    "allow": ("allow", True),
    "remove": ("allow", False),
    "block": ("block", True),
    "unblock": ("block", False),
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="mandacaru.src.proxy.cli",
                                     description="Manage the QR proxy's allow and block lists.")
    parser.add_argument("command", choices=sorted(_ACTIONS) + ["list"])
    parser.add_argument("value", nargs="?", help="an email address or a Google sub")
    args = parser.parse_args(argv)

    url = load_settings().proxy_database_url
    if not url:
        print("PROXY_DATABASE_URL is not set", file=sys.stderr)
        return 2
    if args.command != "list" and not (args.value or "").strip():
        print(args.command + " needs an email address or a Google sub", file=sys.stderr)
        return 2

    Session = store.make_sessionmaker(url)
    with Session() as db:
        if args.command == "list":
            for entry in store.list_entries(db):
                print(entry.kind + "\t" + entry.value)
            return 0
        kind, adding = _ACTIONS[args.command]
        if adding:
            changed = store.add_entry(db, kind, args.value)
        else:
            changed = store.remove_entry(db, kind, args.value)
        db.commit()
        value = args.value.strip().lower()
        if changed:
            print(("added " if adding else "removed ") + kind + "\t" + value)
        else:
            print(("already listed: " if adding else "not listed: ") + kind + "\t" + value)
        return 0


if __name__ == "__main__":
    sys.exit(main())
