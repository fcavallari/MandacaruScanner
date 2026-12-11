"""Analysis and emulation rows: single flight through status rows.

A row is keyed by body hash and JSDecoder build (and the referrer, for an emulation). Only the
caller whose insert created the ``pending`` row dispatches a task; a task runs only after it moved
the row to ``running``. The API sweeper fails rows nobody is finishing. A ``pending`` row it fails
gets ``TIMED_OUT_IN_QUEUE``, and a task that arrives later may still claim it, so a long batch
backlog loses no work. Any other failed row runs again only after an analyst's retry. A dispatch
that failed after its commit leaves a pending row no message will reach, so the sweeper re-sends
each pending static analysis once when it is a few minutes old (``mark_stale_for_redispatch``).
"""
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from sqlalchemy import and_, or_, update
from sqlalchemy.orm import Session

from ..database import models
from .jsdecoder import Outcome

PENDING = "pending"
RUNNING = "running"
FAILED = "failed"

TIMED_OUT_IN_QUEUE = "timed out in queue"
TIMED_OUT_RUNNING = "timed out while running"
PENDING_TIMEOUT = timedelta(minutes=15)
RUNNING_TIMEOUT = timedelta(minutes=5)
# A pending analysis this old may have lost its message (a broker blip after the commit); the
# sweeper re-sends it once. Well inside PENDING_TIMEOUT, so the re-sent task can still claim it.
REDISPATCH_AFTER = timedelta(minutes=5)
REDISPATCH_BATCH = 500  # rows re-sent per sweep at most; the rest wait for the next pass

# The emulation key for a visit that sends no referrer.
NO_REFERRER = "none"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _insert_pending(session: Session, model, values: dict) -> bool:
    """INSERT ... ON CONFLICT DO NOTHING; True when this call created the row."""
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    elif dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert
    else:  # pragma: no cover - the app runs on Postgres, the tests on SQLite
        raise RuntimeError("unsupported database: %s" % dialect)
    now = _now()
    statement = insert(model).values(state=PENDING, created_at=now, updated_at=now, **values)
    created = session.execute(statement.on_conflict_do_nothing()).rowcount == 1
    session.commit()
    return created


def _claim(session: Session, model, key: dict) -> Optional[bytes]:
    """Move a claimable row to running and return the body to run on, else None."""
    claimable = or_(model.state == PENDING, and_(model.state == FAILED, model.error == TIMED_OUT_IN_QUEUE))
    conditions = [getattr(model, column) == value for column, value in key.items()]
    claimed = session.execute(
        update(model).where(claimable, *conditions)
        .values(state=RUNNING, error=None, updated_at=_now())
        .execution_options(synchronize_session=False)
    ).rowcount
    session.commit()
    if claimed != 1:
        return None
    body = session.get(models.ScriptBody, key["sha256"])
    return None if body is None else bytes(body.body)


def _finish(session: Session, model, key: dict, outcome: Outcome) -> None:
    report = outcome.report
    if report is not None and outcome.not_utf8:
        report = dict(report, mandacaru={"not_utf8": True})
    conditions = [getattr(model, column) == value for column, value in key.items()]
    session.execute(
        update(model).where(*conditions)
        .values(state=outcome.state, report=report, error=outcome.error, updated_at=_now())
        .execution_options(synchronize_session=False)
    )
    session.commit()


def _retry(session: Session, model, key: dict) -> bool:
    conditions = [getattr(model, column) == value for column, value in key.items()]
    reset = session.execute(
        update(model).where(model.state == FAILED, *conditions)
        .values(state=PENDING, error=None, report=None, updated_at=_now())
        .execution_options(synchronize_session=False)
    ).rowcount
    session.commit()
    return reset == 1


def request_analysis(session: Session, sha256: str, build: str) -> bool:
    return _insert_pending(session, models.ScriptAnalysis, {"sha256": sha256, "build": build})


def claim_analysis(session: Session, sha256: str, build: str) -> Optional[bytes]:
    return _claim(session, models.ScriptAnalysis, {"sha256": sha256, "build": build})


def finish_analysis(session: Session, sha256: str, build: str, outcome: Outcome) -> None:
    _finish(session, models.ScriptAnalysis, {"sha256": sha256, "build": build}, outcome)


def retry_analysis(session: Session, sha256: str, build: str) -> bool:
    """Put a failed row back to pending; True when this call did, so the caller dispatches. The
    re-dispatch marker is cleared too, so the sweeper may re-send this new pending spell once."""
    model = models.ScriptAnalysis
    reset = session.execute(
        update(model).where(model.state == FAILED, model.sha256 == sha256, model.build == build)
        .values(state=PENDING, error=None, report=None, redispatched_at=None, updated_at=_now())
        .execution_options(synchronize_session=False)
    ).rowcount
    session.commit()
    return reset == 1


def request_emulation(session: Session, sha256: str, build: str, referrer: str) -> bool:
    return _insert_pending(session, models.ScriptEmulation,
                           {"sha256": sha256, "build": build, "referrer": referrer})


def claim_emulation(session: Session, sha256: str, build: str, referrer: str) -> Optional[bytes]:
    return _claim(session, models.ScriptEmulation, {"sha256": sha256, "build": build, "referrer": referrer})


def finish_emulation(session: Session, sha256: str, build: str, referrer: str, outcome: Outcome) -> None:
    _finish(session, models.ScriptEmulation, {"sha256": sha256, "build": build, "referrer": referrer}, outcome)


def retry_emulation(session: Session, sha256: str, build: str, referrer: str) -> bool:
    return _retry(session, models.ScriptEmulation, {"sha256": sha256, "build": build, "referrer": referrer})


def sweep_analysis_rows(session: Session, now: Optional[datetime] = None) -> int:
    """Fail analysis and emulation rows stuck pending or running; returns how many. Each rule is
    one conditional UPDATE, so a task that just moved a row on is never overwritten."""
    now = now or _now()
    swept = 0
    for model in (models.ScriptAnalysis, models.ScriptEmulation):
        for state, timeout, reason in ((PENDING, PENDING_TIMEOUT, TIMED_OUT_IN_QUEUE),
                                       (RUNNING, RUNNING_TIMEOUT, TIMED_OUT_RUNNING)):
            swept += session.execute(
                update(model).where(model.state == state, model.updated_at < now - timeout)
                .values(state=FAILED, error=reason, updated_at=now)
                .execution_options(synchronize_session=False)
            ).rowcount
    session.commit()
    return swept


def mark_stale_for_redispatch(session: Session, build: Optional[str], now: Optional[datetime] = None,
                              limit: int = REDISPATCH_BATCH) -> List[str]:
    """Pending static analyses of ``build`` older than ``REDISPATCH_AFTER`` that were never
    re-sent: mark each as re-sent and return their hashes, for the caller to dispatch after this
    commit. The dispatch after a commit can fail (sink, paste, opened script) and nothing else would
    send the row again; the 15-minute sweep only fails it.

    Each row is marked with its own conditional UPDATE that repeats the selection, so a row a
    worker claimed in between is left alone. ``updated_at`` isn't touched, so the pending timeout
    still runs from the row's own start, and a row is re-sent at most once per pending spell: a
    stopped analysis worker gets one extra message per row in Redis, not one per sweep."""
    if build is None:
        return []
    now = now or _now()
    model = models.ScriptAnalysis
    stale = (model.build == build, model.state == PENDING, model.redispatched_at.is_(None),
             model.updated_at < now - REDISPATCH_AFTER)
    candidates = [sha for (sha,) in session.query(model.sha256).filter(*stale)
                  .order_by(model.updated_at).limit(limit).all()]
    marked = []  # type: List[str]
    for sha in candidates:
        if session.execute(
            update(model).where(model.sha256 == sha, *stale)
            # updated_at set to itself, or the column's onupdate would restart the pending clock.
            .values(redispatched_at=now, updated_at=model.updated_at)
            .execution_options(synchronize_session=False)
        ).rowcount == 1:
            marked.append(sha)
    session.commit()
    return marked


def unmark_redispatch(session: Session, build: str, hashes: List[str]) -> None:
    """Give rows back their one re-send when it never left (the broker refused it), so the next
    sweep tries again; only rows still pending, and without moving the pending clock."""
    if not hashes:
        return
    model = models.ScriptAnalysis
    session.execute(
        update(model).where(model.build == build, model.state == PENDING, model.sha256.in_(hashes))
        .values(redispatched_at=None, updated_at=model.updated_at)
        .execution_options(synchronize_session=False)
    )
    session.commit()
