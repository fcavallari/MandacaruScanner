"""Writing kept script bodies and their occurrences.

Bodies are shared by every scan that kept the same bytes, keyed by SHA-256. A write upserts them in
ascending hash order (so two loads sharing bodies can't deadlock each other) and touches
``last_seen_at``, which the retention purge's grace period reads.
"""
import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, text, update
from sqlalchemy.exc import DBAPIError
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
    session.add(models.ScanScript(job_id=job_id, sha256=sha, kind=PASTE, url=_cut(url), size=len(body)))
    session.commit()
    return sha


RETRYABLE_PGCODES = ("40P01", "40001")  # deadlock detected, serialization failure


def _occurrence(job_id: str, script: Any, profile: str, page_url: str, final_url: Optional[str],
                site_domain: Optional[str], now: datetime) -> models.ScanScript:
    position = script.position or {}
    return models.ScanScript(
        job_id=job_id, sha256=script.sha256, kind=script.kind, url=_cut(script.url),
        start_line=position.get("line"), start_column=position.get("column"), caller=_cut(script.caller),
        page_url=_cut(page_url), profile=profile, final_url=_cut(final_url),
        site_domain=site_domain, cut_from=script.cut_from, size=script.cut_from or len(script.body),
        scanner_marks=list(script.scanner_marks) or None, created_at=now)


def _not_kept(job_id: str, entry: Any, profile: str, page_url: str, final_url: Optional[str],
              site_domain: Optional[str], now: datetime) -> models.ScanScript:
    return models.ScanScript(
        job_id=job_id, sha256=None, kind=entry.kind, url=_cut(entry.url), caller=_cut(entry.caller),
        page_url=_cut(page_url), profile=profile, final_url=_cut(final_url),
        site_domain=site_domain, not_kept_reason=entry.reason, size=entry.size, created_at=now)


def _cut(text: Optional[str]) -> Optional[str]:
    """Page-supplied text (a URL, a stage's self-given caller) as Postgres can store it: cut, with
    NUL removed and anything UTF-8 can't encode (a lone surrogate) replaced. Either would fail the
    load's whole transaction."""
    if not isinstance(text, str):
        return None
    return text[:MAX_URL_CHARS].replace("\x00", "").encode("utf-8", "replace").decode("utf-8")


MAX_URL_CHARS = 2000  # page-supplied URLs (a data: URL is already cut to 300 by the capture)


# Bounds on the sink's own transaction (PostgreSQL only): a lock held elsewhere or a stalled
# statement makes the write fail and be logged rather than hold up a scan that already finished.
SINK_LOCK_TIMEOUT = "5s"
SINK_STATEMENT_TIMEOUT = "20s"


def _bound_transaction(session: Session) -> None:
    """SET LOCAL lasts until this transaction ends, so each attempt (after a retry's rollback)
    sets it again, and the pooled connection goes back without it. SQLite has no such settings."""
    if session.get_bind().dialect.name != "postgresql":
        return
    session.execute(text(f"SET LOCAL lock_timeout = '{SINK_LOCK_TIMEOUT}'"))
    session.execute(text(f"SET LOCAL statement_timeout = '{SINK_STATEMENT_TIMEOUT}'"))


def _write_load(session: Session, job_id: str, profile: str, page_url: str, final_url: Optional[str],
                captures: Any, site_domain: Optional[str], build: Optional[str]) -> List[str]:
    _bound_transaction(session)
    now = datetime.now(timezone.utc)
    bodies = {script.sha256: script.body for script in captures.scripts}
    upsert_bodies(session, bodies, now)
    for script in captures.scripts:
        session.add(_occurrence(job_id, script, profile, page_url, final_url, site_domain, now))
    for entry in captures.not_kept:
        session.add(_not_kept(job_id, entry, profile, page_url, final_url, site_domain, now))
    created: List[str] = []
    if build is not None:
        insert = _insert(session)
        for sha in sorted(bodies):
            statement = insert(models.ScriptAnalysis).values(
                sha256=sha, build=build, state="pending", created_at=now, updated_at=now)
            if session.execute(statement.on_conflict_do_nothing()).rowcount == 1:
                created.append(sha)
    more = getattr(captures, "not_kept_more", 0) or 0
    if more > 0:
        # Last, after every other row lock this load takes, so two loads of one job queue on the
        # job row without deadlocking; an increment in SQL, so concurrent loads don't lose counts.
        # updated_at is set to itself: it is the stuck-job sweeper's clock, which the column's
        # onupdate would otherwise restart with every load.
        job = models.ScanJob
        session.execute(update(job).where(job.id == job_id)
                        .values(scripts_not_kept_more=func.coalesce(job.scripts_not_kept_more, 0) + more,
                                updated_at=job.updated_at)
                        .execution_options(synchronize_session=False))
    session.commit()
    return created


def store_load(session: Session, job_id: str, profile: str, page_url: str, final_url: Optional[str],
               captures: Any, site_domain: Optional[str], build: Optional[str]) -> List[str]:
    """One load's kept bodies, their occurrences and what was seen but not kept, in one transaction,
    plus a pending analysis row for ``build`` (the current JSDecoder build; None: not installed
    here) for each body that has none, and the load's not-kept overflow (entries past the 200
    listed) added to ``scan_jobs.scripts_not_kept_more``. Returns the hashes whose rows this call
    created, for the caller to dispatch once the commit is done. A deadlock or serialization
    failure is retried once. On PostgreSQL the transaction has a lock and a statement timeout."""
    for attempt in (1, 2):
        try:
            return _write_load(session, job_id, profile, page_url, final_url, captures, site_domain, build)
        except DBAPIError as error:
            session.rollback()
            code = getattr(getattr(error, "orig", None), "pgcode", None)
            if attempt == 2 or code not in RETRYABLE_PGCODES:
                raise
    return []  # pragma: no cover - the loop returns or raises

