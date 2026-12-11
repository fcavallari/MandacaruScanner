"""Analysis and emulation rows: who dispatches (only the inserter of the pending row), how a task
claims a row, how results are stored, and how the sweeper fails rows nobody is finishing."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker

BUILD = "08cd85fd3c086ce00af19f5a55a408c3cded3fae"
SHA = "a" * 64


@compiles(JSONB, "sqlite")
def _jsonb_as_json_on_sqlite(_type, _compiler, **_kw):
    return "JSON"


@pytest.fixture
def Session(tmp_path):
    from mandacaru.src.database import models
    from mandacaru.src.database.session import Base

    engine = create_engine(f"sqlite:///{tmp_path / 'runs.db'}")

    @event.listens_for(engine, "connect")
    def _foreign_keys_on(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    with Session() as s:
        s.add(models.ScriptBody(sha256=SHA, body=b"x()", size=3))
        s.commit()
    yield Session
    engine.dispose()


def _analysis(Session):
    from mandacaru.src.database import models

    with Session() as s:
        return s.get(models.ScriptAnalysis, (SHA, BUILD))


def test_only_the_inserter_of_the_pending_row_dispatches(Session):
    from mandacaru.src.analysis import runs

    with Session() as s:
        assert runs.request_analysis(s, SHA, BUILD) is True
        assert runs.request_analysis(s, SHA, BUILD) is False
    assert _analysis(Session).state == "pending"


def test_a_running_row_is_not_dispatched_again(Session):
    from mandacaru.src.analysis import runs

    with Session() as s:
        runs.request_analysis(s, SHA, BUILD)
        assert runs.claim_analysis(s, SHA, BUILD) == b"x()"
        assert runs.request_analysis(s, SHA, BUILD) is False
        assert runs.claim_analysis(s, SHA, BUILD) is None
    assert _analysis(Session).state == "running"


def test_finishing_stores_state_report_and_the_utf8_note(Session):
    from mandacaru.src.analysis import runs
    from mandacaru.src.analysis.jsdecoder import Outcome

    with Session() as s:
        runs.request_analysis(s, SHA, BUILD)
        runs.claim_analysis(s, SHA, BUILD)
        runs.finish_analysis(s, SHA, BUILD, Outcome("read", {"findings": [{"id": "websocket"}]}, None, True))
    row = _analysis(Session)
    assert row.state == "read"
    assert row.report["findings"] == [{"id": "websocket"}]
    assert row.report["mandacaru"] == {"not_utf8": True}
    assert row.error is None


def test_sweeper_fails_old_running_and_pending_rows_and_leaves_fresh_ones(Session):
    from mandacaru.src.analysis import runs
    from mandacaru.src.database import models

    now = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
    with Session() as s:
        s.add(models.ScriptBody(sha256="b" * 64, body=b"y()", size=3))
        s.add(models.ScriptBody(sha256="c" * 64, body=b"z()", size=3))
        s.commit()
        s.add(models.ScriptAnalysis(sha256=SHA, build=BUILD, state="running", updated_at=now - timedelta(minutes=6)))
        s.add(models.ScriptAnalysis(sha256="b" * 64, build=BUILD, state="running", updated_at=now - timedelta(minutes=2)))
        s.add(models.ScriptAnalysis(sha256="c" * 64, build=BUILD, state="pending", updated_at=now - timedelta(minutes=16)))
        s.add(models.ScriptEmulation(sha256=SHA, build=BUILD, referrer="none", state="running",
                                     updated_at=now - timedelta(minutes=6)))
        s.commit()
        assert runs.sweep_analysis_rows(s, now) == 3
        rows = {(r.sha256[0], r.state, r.error) for r in s.query(models.ScriptAnalysis)}
        emulation = s.query(models.ScriptEmulation).one()
    assert ("a", "failed", runs.TIMED_OUT_RUNNING) in rows
    assert ("b", "running", None) in rows
    assert ("c", "failed", runs.TIMED_OUT_IN_QUEUE) in rows
    assert (emulation.state, emulation.error) == ("failed", runs.TIMED_OUT_RUNNING)


def test_a_stale_pending_analysis_is_redispatched_exactly_once(Session, monkeypatch):
    """A pending row whose message may be lost is re-sent once, to the batch queue: not a fresh
    one, not another build's, not a running one, never twice, and without moving the 15-minute
    clock, so the sweep still fails it in time."""
    from mandacaru.src.analysis import jsdecoder, runs
    from mandacaru.src.database import models
    from mandacaru.src.workers import celery_app

    now = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
    six_ago = now - timedelta(minutes=6)
    with Session() as s:
        for c in "bcd":
            s.add(models.ScriptBody(sha256=c * 64, body=c.encode(), size=1))
        s.commit()
        s.add(models.ScriptAnalysis(sha256=SHA, build=BUILD, state="pending", updated_at=six_ago))
        s.add(models.ScriptAnalysis(sha256="b" * 64, build=BUILD, state="pending",
                                    updated_at=now - timedelta(minutes=2)))
        s.add(models.ScriptAnalysis(sha256="c" * 64, build="f" * 40, state="pending", updated_at=six_ago))
        s.add(models.ScriptAnalysis(sha256="d" * 64, build=BUILD, state="running",
                                    updated_at=now - timedelta(minutes=4)))
        s.commit()

    monkeypatch.setattr(jsdecoder, "current_build", lambda: BUILD)
    sent = []
    monkeypatch.setattr(celery_app.analyze_script, "apply_async",
                        lambda args, queue=None: sent.append((args, queue)))
    with Session() as s:
        assert celery_app.redispatch_stale_analyses(s, now) == 1
        assert celery_app.redispatch_stale_analyses(s, now + timedelta(minutes=1)) == 0
    assert sent == [((SHA, BUILD), celery_app.ANALYSIS_BATCH)]
    row = _analysis(Session)
    assert row.state == "pending" and row.redispatched_at is not None
    assert row.updated_at.replace(tzinfo=timezone.utc) == six_ago  # the pending clock didn't move

    with Session() as s:
        runs.sweep_analysis_rows(s, now + timedelta(minutes=10))  # 16 minutes after it was queued
    assert (_analysis(Session).state, _analysis(Session).error) == ("failed", runs.TIMED_OUT_IN_QUEUE)


def test_a_redispatch_the_broker_refused_is_tried_again_on_the_next_sweep(Session, monkeypatch):
    from mandacaru.src.analysis import jsdecoder
    from mandacaru.src.database import models
    from mandacaru.src.workers import celery_app

    now = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
    queued = now - timedelta(minutes=6)
    with Session() as s:
        s.add(models.ScriptBody(sha256="b" * 64, body=b"y()", size=3))
        s.commit()
        s.add(models.ScriptAnalysis(sha256=SHA, build=BUILD, state="pending", updated_at=queued))
        s.add(models.ScriptAnalysis(sha256="b" * 64, build=BUILD, state="pending", updated_at=queued))
        s.commit()
    monkeypatch.setattr(jsdecoder, "current_build", lambda: BUILD)
    broker = {"up": False}
    sent = []

    def dispatch(sha, build, now=False):
        if not broker["up"]:
            raise ConnectionError("redis unavailable")
        sent.append(sha)

    monkeypatch.setattr(celery_app, "dispatch_analysis", dispatch)
    with Session() as s:
        assert celery_app.redispatch_stale_analyses(s, now) == 0
        assert [r.redispatched_at for r in s.query(models.ScriptAnalysis)] == [None, None]
        broker["up"] = True
        assert celery_app.redispatch_stale_analyses(s, now + timedelta(minutes=1)) == 2
        assert celery_app.redispatch_stale_analyses(s, now + timedelta(minutes=2)) == 0
        rows = s.query(models.ScriptAnalysis).all()
        assert all(r.redispatched_at is not None for r in rows)
        assert all(r.updated_at.replace(tzinfo=timezone.utc) == queued for r in rows)
    assert sorted(sent) == [SHA, "b" * 64]


def test_no_jsdecoder_here_redispatches_nothing(Session):
    from mandacaru.src.analysis import runs
    from mandacaru.src.database import models

    now = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
    with Session() as s:
        s.add(models.ScriptAnalysis(sha256=SHA, build=BUILD, state="pending", updated_at=now - timedelta(minutes=9)))
        s.commit()
        assert runs.mark_stale_for_redispatch(s, None, now) == []
    assert _analysis(Session).redispatched_at is None


def test_a_retried_row_may_be_redispatched_once_more(Session):
    from mandacaru.src.analysis import runs
    from mandacaru.src.database import models

    now = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
    with Session() as s:
        s.add(models.ScriptAnalysis(sha256=SHA, build=BUILD, state="failed", error="JSDecoder crashed",
                                    updated_at=now - timedelta(minutes=30), redispatched_at=now - timedelta(minutes=25)))
        s.commit()
        assert runs.retry_analysis(s, SHA, BUILD) is True
    row = _analysis(Session)
    assert (row.state, row.error, row.redispatched_at) == ("pending", None, None)


def test_a_row_failed_as_timed_out_in_queue_is_still_claimed(Session):
    from mandacaru.src.analysis import runs
    from mandacaru.src.database import models

    with Session() as s:
        s.add(models.ScriptAnalysis(sha256=SHA, build=BUILD, state="failed", error=runs.TIMED_OUT_IN_QUEUE))
        s.commit()
        assert runs.claim_analysis(s, SHA, BUILD) == b"x()"
    assert _analysis(Session).state == "running"


def test_a_row_failed_otherwise_is_claimed_only_after_a_retry(Session):
    from mandacaru.src.analysis import runs
    from mandacaru.src.database import models

    with Session() as s:
        s.add(models.ScriptAnalysis(sha256=SHA, build=BUILD, state="failed", error="JSDecoder timed out after 30 s"))
        s.commit()
        assert runs.claim_analysis(s, SHA, BUILD) is None
        assert runs.retry_analysis(s, SHA, BUILD) is True
        assert runs.retry_analysis(s, SHA, BUILD) is False
        assert runs.claim_analysis(s, SHA, BUILD) == b"x()"


def test_emulation_rows_are_single_flight_per_referrer(Session):
    from mandacaru.src.analysis import runs
    from mandacaru.src.analysis.jsdecoder import Outcome
    from mandacaru.src.database import models

    with Session() as s:
        assert runs.request_emulation(s, SHA, BUILD, "none") is True
        assert runs.request_emulation(s, SHA, BUILD, "none") is False
        assert runs.request_emulation(s, SHA, BUILD, "https://www.google.com/") is True
        assert runs.claim_emulation(s, SHA, BUILD, "none") == b"x()"
        runs.finish_emulation(s, SHA, BUILD, "none", Outcome("failed", None, "JSDecoder timed out after 50 s"))
        row = s.get(models.ScriptEmulation, (SHA, BUILD, "none"))
    assert (row.state, row.error) == ("failed", "JSDecoder timed out after 50 s")


def test_the_task_runs_jsdecoder_on_a_claimed_row_and_skips_another_build(Session, monkeypatch):
    from mandacaru.src.analysis import jsdecoder, runs
    from mandacaru.src.database import session as db_session
    from mandacaru.src.workers import celery_app

    monkeypatch.setattr(db_session, "SessionLocal", Session)
    monkeypatch.setattr(jsdecoder, "current_build", lambda: BUILD)
    seen = []
    monkeypatch.setattr(jsdecoder, "analyse", lambda body, **kw: seen.append((body, kw)) or
                        jsdecoder.Outcome("nothing_recognised", {"findings": []}, None))
    with Session() as s:
        runs.request_analysis(s, SHA, BUILD)
        runs.request_analysis(s, SHA, "f" * 40)

    assert "nothing_recognised" in celery_app.analyze_script(SHA, BUILD)
    assert "another JSDecoder build" in celery_app.analyze_script(SHA, "f" * 40)
    assert "not claimable" in celery_app.analyze_script(SHA, BUILD)  # a re-delivered message
    assert seen == [(b"x()", {})]
    assert _analysis(Session).state == "nothing_recognised"
