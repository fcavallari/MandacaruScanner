"""Script store schema: the kept script bodies, their occurrences, analyses and emulations, the
expired-scan records, and the database-level cascades from scan_jobs. Runs against a throwaway
SQLite database with foreign keys switched on, so ON DELETE CASCADE is enforced as on Postgres."""
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, delete, event, func, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker


@compiles(JSONB, "sqlite")
def _jsonb_as_json_on_sqlite(_type, _compiler, **_kw):
    return "JSON"


@pytest.fixture
def Session(tmp_path):
    from mandacaru.src.database import models  # noqa: F401 - registers the tables on Base
    from mandacaru.src.database.session import Base

    engine = create_engine(f"sqlite:///{tmp_path / 'store.db'}")

    @event.listens_for(engine, "connect")
    def _foreign_keys_on(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine)
    engine.dispose()


def _body(sha, text=b"alert(1)"):
    from mandacaru.src.database import models

    return models.ScriptBody(sha256=sha, body=text, size=len(text))


def _count(s, model):
    return s.scalar(select(func.count()).select_from(model))


def test_deleting_a_job_removes_its_result_and_occurrences_but_keeps_bodies(Session):
    from mandacaru.src.database import models

    with Session() as s:
        s.add(models.ScanJob(id="job-1", target_url="https://shop.example/", status="completed"))
        s.add(models.ScanJob(id="job-2", target_url="https://other.example/", status="completed"))
        s.add(_body("a" * 64))
        s.flush()
        s.add(models.ScanResult(id="res-1", job_id="job-1", target_url="https://shop.example/"))
        s.add(models.ScanScript(job_id="job-1", sha256="a" * 64, kind="external",
                                url="https://cdn.example/x.js", site_domain="shop.example",
                                scanner_marks=["skimmer_rule"]))
        s.add(models.ScanScript(job_id="job-1", sha256="a" * 64, kind="inline",
                                page_url="https://shop.example/", start_line=12, start_column=4))
        s.add(models.ScanScript(job_id="job-2", sha256="a" * 64, kind="external",
                                url="https://cdn.example/x.js"))
        s.commit()

        # A Core delete, as a batch purge issues it: no ORM cascade, only the database's.
        s.execute(delete(models.ScanJob).where(models.ScanJob.id == "job-1"))
        s.commit()

        assert _count(s, models.ScanResult) == 0
        assert [r.job_id for r in s.scalars(select(models.ScanScript))] == ["job-2"]
        assert s.get(models.ScriptBody, "a" * 64) is not None


def test_deleting_a_body_removes_its_analyses_and_emulations(Session):
    from mandacaru.src.database import models

    with Session() as s:
        s.add(_body("b" * 64))
        s.add(_body("c" * 64))
        s.flush()
        s.add(models.ScriptAnalysis(sha256="b" * 64, build="abc123", state="read",
                                    report={"findings": []}))
        s.add(models.ScriptEmulation(sha256="b" * 64, build="abc123", referrer="google",
                                     state="pending"))
        s.add(models.ScriptAnalysis(sha256="c" * 64, build="abc123", state="read"))
        s.commit()

        s.execute(delete(models.ScriptBody).where(models.ScriptBody.sha256 == "b" * 64))
        s.commit()

        assert [a.sha256 for a in s.scalars(select(models.ScriptAnalysis))] == ["c" * 64]
        assert _count(s, models.ScriptEmulation) == 0


def test_a_not_kept_entry_has_no_body(Session):
    from mandacaru.src.database import models

    with Session() as s:
        s.add(models.ScanJob(id="job-1", target_url="https://shop.example/", status="completed"))
        s.flush()
        s.add(models.ScanScript(job_id="job-1", sha256=None, kind="external",
                                url="https://cdn.example/huge.js", not_kept_reason="too_large",
                                size=9_000_000))
        s.commit()

        row = s.scalars(select(models.ScanScript)).one()
        assert row.sha256 is None
        assert row.not_kept_reason == "too_large"
        assert row.size == 9_000_000


def test_analyses_of_one_body_under_different_builds_coexist(Session):
    from mandacaru.src.database import models

    with Session() as s:
        s.add(_body("d" * 64))
        s.flush()
        s.add(models.ScriptAnalysis(sha256="d" * 64, build="old-build", state="read"))
        s.add(models.ScriptAnalysis(sha256="d" * 64, build="new-build", state="pending"))
        s.commit()

        builds = sorted(a.build for a in s.scalars(select(models.ScriptAnalysis)))
        assert builds == ["new-build", "old-build"]


def test_each_loads_not_kept_overflow_adds_up_on_the_job_and_a_redelivery_resets_it(Session):
    from mandacaru.src.database import models
    from mandacaru.src.database.script_store import store_load
    from mandacaru.src.scanner.script_capture import LoadCaptures, NotKept
    from mandacaru.src.workers.celery_app import _forget_scripts

    def load(more):
        return LoadCaptures(scripts=[], not_kept=[NotKept(kind="external", reason="page_cap",
                                                          url="https://shop.example/n.js")],
                            not_kept_more=more)

    started = datetime(2026, 12, 11, 12, 0)
    with Session() as s:
        s.add(models.ScanJob(id="job-1", target_url="https://shop.example/", status="running", updated_at=started))
        s.commit()
        store_load(s, "job-1", "default", "https://shop.example/", None, load(0), "shop.example", None)
        assert s.get(models.ScanJob, "job-1").scripts_not_kept_more is None  # nothing overflowed
        store_load(s, "job-1", "default", "https://shop.example/", None, load(50), "shop.example", None)
        store_load(s, "job-1", "googlebot", "https://shop.example/", None, load(7), "shop.example", None)
        s.expire_all()
        assert s.get(models.ScanJob, "job-1").scripts_not_kept_more == 57
        assert s.get(models.ScanJob, "job-1").updated_at == started  # the stuck-job clock didn't move
        assert _count(s, models.ScanScript) == 3

        _forget_scripts(s, "job-1")
        s.commit()
        s.expire_all()
        assert s.get(models.ScanJob, "job-1").scripts_not_kept_more is None
        assert _count(s, models.ScanScript) == 0


def test_the_sinks_transaction_is_time_bounded_on_postgres_only():
    from types import SimpleNamespace

    from mandacaru.src.database.script_store import _bound_transaction

    class FakeSession:
        def __init__(self, dialect):
            self.dialect, self.sql = dialect, []

        def get_bind(self):
            return SimpleNamespace(dialect=SimpleNamespace(name=self.dialect))

        def execute(self, statement):
            self.sql.append(str(statement))

    postgres, sqlite = FakeSession("postgresql"), FakeSession("sqlite")
    _bound_transaction(postgres)
    _bound_transaction(sqlite)
    assert postgres.sql == ["SET LOCAL lock_timeout = '5s'", "SET LOCAL statement_timeout = '20s'"]
    assert sqlite.sql == []


def test_an_expired_paste_has_no_target_url(Session):
    from mandacaru.src.database import models

    ran = datetime(2026, 11, 1, tzinfo=timezone.utc)
    with Session() as s:
        s.add(models.ExpiredScan(id="paste-1", kind="paste", target_url=None, profile="default",
                                 compare=False, checkout=False, created_at=ran,
                                 expired_at=datetime(2026, 12, 1, tzinfo=timezone.utc)))
        s.commit()

        row = s.get(models.ExpiredScan, "paste-1")
        assert row.target_url is None
        assert row.kind == "paste"
