"""Analysis and emulation rows: single flight through status rows.

A row is keyed by body hash and JSDecoder build (and the referrer, for an emulation). Only the
caller whose insert created the ``pending`` row dispatches a task; a task runs only after it moved
the row to ``running``. The API sweeper fails rows nobody is finishing. A ``pending`` row it fails
gets ``TIMED_OUT_IN_QUEUE``, and a task that arrives later may still claim it, so a long batch
backlog loses no work. Any other failed row runs again only after an analyst's retry.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional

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
    """Put a failed row back to pending; True when this call did, so the caller dispatches."""
    return _retry(session, models.ScriptAnalysis, {"sha256": sha256, "build": build})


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
