"""Client API keys: making, checking, rotating and revoking them, plus the admin CLI.

A key is ``mk_<prefix>_<secret>``: ``mk_`` so a leaked key is easy to spot in logs and secret
scanners, an 8-character hex prefix that finds the client's row (and may be logged), and a
32-byte random secret. Only the SHA-256 hex of the whole key is stored; the key is shown once, when
it is made. The secret is random, so a fast hash is enough.

Run on the API container, like the other one-off commands::

    python -m mandacaru.src.api.clients create <name> [--key-only]
    python -m mandacaru.src.api.clients rotate <name> [--key-only]
    python -m mandacaru.src.api.clients revoke <name>
    python -m mandacaru.src.api.clients list
    python -m mandacaru.src.api.clients set-limits <name> [--max-in-flight N] [--probes-per-hour N]
        [--submits-per-minute N] [--reads-per-minute N] | --clear
"""
import argparse
import hashlib
import hmac
import re
import secrets
import sys
import uuid
from typing import Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from ..database import models
from ..database.models import utcnow

KEY_MARK = "mk"
_PREFIX_RE = re.compile(r"[0-9a-f]{8}")
LIMIT_FIELDS = ("max_in_flight", "probes_per_hour", "submits_per_minute", "reads_per_minute")


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def generate_key() -> Tuple[str, str, str]:
    """A new key, its prefix and its hash: ``(key, prefix, key_hash)``."""
    prefix = secrets.token_hex(4)
    key = f"{KEY_MARK}_{prefix}_{secrets.token_urlsafe(32)}"
    return key, prefix, hash_key(key)


def _client(db: Session, name: str) -> Optional[models.ApiClient]:
    return db.query(models.ApiClient).filter_by(name=name).one_or_none()


def authenticate(db: Session, key: Optional[str]) -> Optional[models.ApiClient]:
    """The client a key belongs to, or None for a missing, malformed, unknown, revoked or wrong key.

    Callers answer every None the same way, so nothing tells which it was.
    """
    if not key:
        return None
    # The secret is URL-safe base64 and may itself hold "_", so split only twice.
    parts = key.split("_", 2)
    if len(parts) != 3 or parts[0] != KEY_MARK or not _PREFIX_RE.fullmatch(parts[1]) or not parts[2]:
        return None
    client = db.query(models.ApiClient).filter_by(key_prefix=parts[1]).one_or_none()
    if client is None:
        return None
    if not hmac.compare_digest(hash_key(key), client.key_hash):
        return None
    if client.revoked_at is not None:
        return None
    return client


def rotate_client(db: Session, name: str) -> str:
    """Give ``name`` a new key (making the client if it doesn't exist) and return it.

    The old key stops working, and a revoked client is active again.
    """
    key, prefix, key_hash = generate_key()
    client = _client(db, name)
    if client is None:
        db.add(models.ApiClient(id=str(uuid.uuid4()), name=name, key_prefix=prefix, key_hash=key_hash))
    else:
        client.key_prefix = prefix
        client.key_hash = key_hash
        client.revoked_at = None
    db.commit()
    return key


def revoke_client(db: Session, name: str) -> bool:
    """Stop ``name``'s key working. False when there is no such client."""
    client = _client(db, name)
    if client is None:
        return False
    if client.revoked_at is None:
        client.revoked_at = utcnow()
        db.commit()
    return True


def _iso(value) -> Optional[str]:
    return value.isoformat() if value is not None else None


def list_clients(db: Session) -> List[Dict]:
    """Every client by name, without its key hash."""
    rows = db.query(models.ApiClient).order_by(models.ApiClient.name).all()
    return [
        {
            "name": c.name,
            "key_prefix": c.key_prefix,
            "created_at": _iso(c.created_at),
            "revoked_at": _iso(c.revoked_at),
            **{field: getattr(c, field) for field in LIMIT_FIELDS},
        }
        for c in rows
    ]


def set_limits(db: Session, name: str, **limits: Optional[int]) -> bool:
    """Set the given limit overrides (None goes back to the default). False when there is no such
    client."""
    unknown = set(limits) - set(LIMIT_FIELDS)
    if unknown:
        raise TypeError(f"unknown limits: {', '.join(sorted(unknown))}")
    client = _client(db, name)
    if client is None:
        return False
    for field, value in limits.items():
        setattr(client, field, value)
    db.commit()
    return True


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m mandacaru.src.api.clients",
                                     description="Manage client API keys.")
    commands = parser.add_subparsers(dest="command", required=True)

    for command, help_text in (("create", "make a client and print its key once"),
                               ("rotate", "give a client a new key (made if missing) and print it")):
        p = commands.add_parser(command, help=help_text)
        p.add_argument("name")
        p.add_argument("--key-only", action="store_true", help="print only the key")

    commands.add_parser("revoke", help="stop a client's key working").add_argument("name")
    commands.add_parser("list", help="list clients (never their keys)")

    p = commands.add_parser("set-limits", help="override a client's limits")
    p.add_argument("name")
    for field in LIMIT_FIELDS:
        p.add_argument("--" + field.replace("_", "-"), dest=field, type=int)
    p.add_argument("--clear", action="store_true", help="go back to the default limits")
    return parser


def _print_key(name: str, key: str, key_only: bool) -> None:
    if key_only:
        print(key)
    else:
        print(f"Key for {name} (shown once, store it now):\n{key}")


def main(argv: List[str]) -> int:
    parser = _parser()
    args = parser.parse_args(argv)

    from ..database import session as db_session

    db_session.init_db()
    db = db_session.SessionLocal()
    try:
        if args.command == "create":
            if _client(db, args.name) is not None:
                print(f"A client named {args.name} already exists (use rotate for a new key).",
                      file=sys.stderr)
                return 1
            _print_key(args.name, rotate_client(db, args.name), args.key_only)
        elif args.command == "rotate":
            _print_key(args.name, rotate_client(db, args.name), args.key_only)
        elif args.command == "revoke":
            if not revoke_client(db, args.name):
                print(f"No client named {args.name}.", file=sys.stderr)
                return 1
            print(f"Revoked {args.name}.")
        elif args.command == "list":
            for c in list_clients(db):
                limits = " ".join(f"{f}={c[f]}" for f in LIMIT_FIELDS if c[f] is not None) or "defaults"
                print(f"{c['name']}\tmk_{c['key_prefix']}_…\tcreated {c['created_at']}\t"
                      f"{'revoked ' + c['revoked_at'] if c['revoked_at'] else 'active'}\t{limits}")
        elif args.command == "set-limits":
            given = {f: getattr(args, f) for f in LIMIT_FIELDS if getattr(args, f) is not None}
            if args.clear and given:
                parser.error("--clear can't be combined with limits")
            limits = {f: None for f in LIMIT_FIELDS} if args.clear else given
            if not set_limits(db, args.name, **limits):
                print(f"No client named {args.name}.", file=sys.stderr)
                return 1
            print(f"Limits for {args.name} updated.")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
