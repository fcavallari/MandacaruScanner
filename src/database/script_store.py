"""Writing kept script bodies and their occurrences.

Bodies are shared by every scan that kept the same bytes, keyed by SHA-256. A write upserts them in
ascending hash order (so two loads sharing bodies can't deadlock each other) and touches
``last_seen_at``, which the retention purge's grace period reads.
"""
import hashlib
from datetime import datetime, timezone
from typing import Dict, Iterable, Optional

from sqlalchemy.orm import Session

from . import models

# The occurrence kind of pasted text or a pasted URL's script.
PASTE = "paste"


def sha256_hex(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _insert(session: Session):
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    elif dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert
    else:  # pragma: no cover - the app runs on Postgres, the tests on SQLite
        raise RuntimeError("unsupported database: %s" % dialect)
    return insert


def upsert_bodies(session: Session, bodies: Dict[str, bytes], now: Optional[datetime] = None) -> None:
    """Insert each body that isn't stored yet and touch ``last_seen_at`` on every one. No commit."""
    now = now or datetime.now(timezone.utc)
    insert = _insert(session)
    for sha in sorted(bodies):
        body = bodies[sha]
        statement = insert(models.ScriptBody).values(
            sha256=sha, body=body, size=len(body), created_at=now, last_seen_at=now)
        session.execute(statement.on_conflict_do_update(
            index_elements=[models.ScriptBody.sha256], set_={"last_seen_at": now}))


def store_paste(session: Session, job_id: str, body: bytes, url: Optional[str] = None) -> str:
    """Keep a pasted text (or a pasted URL's script, ``url`` its final URL) as the paste job's one
    occurrence; commits and returns the body's hash."""
    sha = sha256_hex(body)
    upsert_bodies(session, {sha: body})
    session.add(models.ScanScript(job_id=job_id, sha256=sha, kind=PASTE, url=url, size=len(body)))
    session.commit()
    return sha


def analysed_or_queued(session: Session, hashes: Iterable[str], build: str) -> set:
    """The hashes that already have an analysis row for ``build``."""
    hashes = list(hashes)
    if not hashes:
        return set()
    rows = session.query(models.ScriptAnalysis.sha256).filter(
        models.ScriptAnalysis.build == build, models.ScriptAnalysis.sha256.in_(hashes))
    return {sha for (sha,) in rows}
