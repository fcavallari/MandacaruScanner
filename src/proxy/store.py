"""The QR proxy's own database: app users, allow/block lists and who owns which scan.

This is separate from Mandacaru's database and has its own declarative `Base`; nothing here
is shared with `src/database`. The schema is small and has no Alembic history:
`make_sessionmaker()` runs `Base.metadata.create_all`, so a column change to an existing table
needs a hand-written migration (or a fresh proxy database).

What is kept about a user is only what the proxy needs: the Google `sub`, the email (used to
match allow/block entries), and first/last seen. Ownership rows are purged after the retention
window; an allow or block entry outlives the user's own deletion.

The helpers here add, change or delete rows and flush where a later query in the same session
needs it, but never commit: the caller owns the transaction.
"""
import datetime
from typing import List, Optional

from sqlalchemy import (
    Boolean, Column, DateTime, Integer, String, UniqueConstraint, create_engine, delete, func,
    select, update,
)
from sqlalchemy.orm import Session, declarative_base, sessionmaker

Base = declarative_base()

ACCESS_KINDS = ("allow", "block")

# A scan the proxy hasn't seen finish within this long no longer counts as in flight, so a scan
# whose user never polled again can't hold a slot forever. Mandacaru fails a running probe after
# 15 minutes but a queued one only after 60, so a long-queued scan may stop counting early: that
# can let a user past the in-flight limit for a while, never lock them out.
IN_FLIGHT_WINDOW = datetime.timedelta(minutes=15)


def utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


class User(Base):
    __tablename__ = "users"

    sub = Column(String(255), primary_key=True)
    email = Column(String(320), nullable=True)
    first_seen = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class AccessEntry(Base):
    __tablename__ = "access_entries"
    __table_args__ = (UniqueConstraint("kind", "value", name="uq_access_entries_kind_value"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    kind = Column(String(16), nullable=False)  # allow | block
    value = Column(String(320), nullable=False)  # lowercased email, or a Google sub
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class OwnedScan(Base):
    __tablename__ = "owned_scans"

    scan_id = Column(String(64), primary_key=True)
    sub = Column(String(255), primary_key=True, index=True)
    url = Column(String(2048), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    finished = Column(Boolean, nullable=False, default=False)


def make_sessionmaker(url: str) -> sessionmaker:
    engine = create_engine(url, pool_pre_ping=True)
    Base.metadata.create_all(bind=engine)
    return sessionmaker(autocommit=False, autoflush=False, bind=engine)


def _norm(value: str) -> str:
    return value.strip().lower()


def touch_user(db: Session, sub: str, email: Optional[str], now: datetime.datetime) -> User:
    user = db.get(User, sub)
    if user is None:
        user = User(sub=sub, email=email, first_seen=now, last_seen=now)
        db.add(user)
    else:
        user.email = email
        user.last_seen = now
    db.flush()
    return user


def is_allowed(db: Session, mode: str, sub: str, email: Optional[str]) -> bool:
    """Blocked → False; `open` mode → True; any other mode is the allowlist."""
    values = {_norm(sub)}
    if email:
        values.add(_norm(email))
    listed = set(db.execute(
        select(AccessEntry.kind).where(AccessEntry.value.in_(values))
    ).scalars())
    if "block" in listed:
        return False
    if mode == "open":
        return True
    return "allow" in listed


def add_entry(db: Session, kind: str, value: str) -> bool:
    """Add an allow or block entry; False when it was already there."""
    if kind not in ACCESS_KINDS:
        raise ValueError("kind must be allow or block")
    value = _norm(value)
    exists = db.execute(
        select(AccessEntry.id).where(AccessEntry.kind == kind, AccessEntry.value == value)
    ).first()
    if exists:
        return False
    db.add(AccessEntry(kind=kind, value=value))
    db.flush()
    return True


def remove_entry(db: Session, kind: str, value: str) -> bool:
    """Remove an allow or block entry; False when there was none."""
    result = db.execute(
        delete(AccessEntry).where(AccessEntry.kind == kind, AccessEntry.value == _norm(value))
    )
    return result.rowcount > 0


def list_entries(db: Session) -> List[AccessEntry]:
    return list(db.execute(
        select(AccessEntry).order_by(AccessEntry.kind, AccessEntry.value)
    ).scalars())


def in_flight(db: Session, sub: str, now: datetime.datetime) -> int:
    """Unfinished scans this user started in the last 15 minutes."""
    return db.execute(
        select(func.count()).select_from(OwnedScan).where(
            OwnedScan.sub == sub,
            OwnedScan.finished.is_(False),
            OwnedScan.created_at >= now - IN_FLIGHT_WINDOW,
        )
    ).scalar_one()


def own(db: Session, sub: str, scan_id: str, url: str, now: datetime.datetime) -> None:
    """Record that `sub` owns `scan_id`; a second call for the same pair changes nothing."""
    values = dict(scan_id=scan_id, sub=sub, url=url, created_at=now, finished=False)
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    elif dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert
    else:
        raise RuntimeError("unsupported database for the proxy store: " + dialect)
    db.execute(insert(OwnedScan).values(**values).on_conflict_do_nothing(
        index_elements=["scan_id", "sub"]))


def owns(db: Session, sub: str, scan_id: str) -> Optional[OwnedScan]:
    return db.execute(
        select(OwnedScan).where(OwnedScan.sub == sub, OwnedScan.scan_id == scan_id)
    ).scalar_one_or_none()


def mark_finished(db: Session, sub: str, scan_id: str) -> None:
    db.execute(
        update(OwnedScan)
        .where(OwnedScan.sub == sub, OwnedScan.scan_id == scan_id)
        .values(finished=True)
        .execution_options(synchronize_session="fetch")
    )


def delete_user(db: Session, sub: str) -> None:
    """Delete the user and their ownership rows. Allow and block entries stay."""
    db.execute(delete(OwnedScan).where(OwnedScan.sub == sub))
    db.execute(delete(User).where(User.sub == sub))


def purge(db: Session, now: datetime.datetime, days: int) -> int:
    """Delete ownership rows older than `days`; returns how many went. Users stay."""
    result = db.execute(
        delete(OwnedScan).where(OwnedScan.created_at < now - datetime.timedelta(days=days))
    )
    return result.rowcount
