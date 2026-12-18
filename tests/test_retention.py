"""The 30-day purge: old scans and pastes go with everything they kept, newer scans keep the bodies
they share, each purged job leaves an expired-scan record, and those records go after a year."""
import os
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)


@compiles(JSONB, "sqlite")
def _jsonb_as_json_on_sqlite(_type, _compiler, **_kw):
    return "JSON"


@pytest.fixture
def Session(tmp_path):
    from mandacaru.src.database import models  # noqa: F401
    from mandacaru.src.database.session import Base

    engine = create_engine(f"sqlite:///{tmp_path / 'retention.db'}")

    @event.listens_for(engine, "connect")
    def _foreign_keys_on(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine)
    engine.dispose()


@pytest.fixture
def artifacts(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    return root


def _job(s, job_id, days_old, kind="url", status="completed", target="https://shop.example/", metadata=None,
         profile="default", site_host=None):
    from mandacaru.src.database import models

    created = NOW - timedelta(days=days_old)
    s.add(models.ScanJob(id=job_id, target_url=target, kind=kind, status=status, profile=profile,
                         site_host=site_host, created_at=created, updated_at=created))
    s.flush()
    if metadata is not None:
        s.add(models.ScanResult(id=f"res_{job_id}", job_id=job_id, target_url=target, metadata_json=metadata))


def _body(s, sha, days_seen):
    from mandacaru.src.database import models

    seen = NOW - timedelta(days=days_seen)
    s.add(models.ScriptBody(sha256=sha, body=b"x()", size=3, created_at=seen, last_seen_at=seen))
    s.flush()


def _occurrence(s, job_id, sha):
    from mandacaru.src.database import models

    s.add(models.ScanScript(job_id=job_id, sha256=sha, kind="external", url="https://shop.example/a.js"))


def _folder(artifacts, job_id):
    path = artifacts / job_id / "screenshots"
    path.mkdir(parents=True)
    (path / "shot.png").write_bytes(b"png")
    return artifacts / job_id


def _purge(Session, artifacts, first_run=False):
    from mandacaru.src.api import retention

    with Session() as s:
        return retention.purge(s, str(artifacts), NOW, first_run=first_run)


def test_a_body_shared_with_a_newer_scan_survives_while_the_old_scan_goes(Session, artifacts):
    from mandacaru.src.database import models

    with Session() as s:
        _job(s, "old", 35, metadata={"hops": []})
        _job(s, "new", 5)
        _body(s, "a" * 64, days_seen=5)
        _occurrence(s, "old", "a" * 64)
        _occurrence(s, "new", "a" * 64)
        s.commit()
    old_folder = _folder(artifacts, "old")
    new_folder = _folder(artifacts, "new")

    _purge(Session, artifacts)

    with Session() as s:
        assert [j.id for j in s.query(models.ScanJob)] == ["new"]
        assert s.query(models.ScanResult).count() == 0
        assert [o.job_id for o in s.query(models.ScanScript)] == ["new"]
        assert s.query(models.ScriptBody).count() == 1
    assert not old_folder.exists()
    assert new_folder.exists()


def test_an_orphan_body_goes_after_the_grace_with_its_analyses(Session, artifacts):
    from mandacaru.src.database import models

    with Session() as s:
        _job(s, "old", 35)
        _body(s, "a" * 64, days_seen=35)
        _body(s, "b" * 64, days_seen=0)  # seen an hour ago by a scan that then failed to link it
        _occurrence(s, "old", "a" * 64)
        s.add(models.ScriptAnalysis(sha256="a" * 64, build="f" * 40, state="read"))
        s.add(models.ScriptEmulation(sha256="a" * 64, build="f" * 40, referrer="none", state="read"))
        s.commit()

    _purge(Session, artifacts)

    with Session() as s:
        assert [b.sha256[0] for b in s.query(models.ScriptBody)] == ["b"]
        assert s.query(models.ScriptAnalysis).count() == 0
        assert s.query(models.ScriptEmulation).count() == 0


def test_an_old_paste_goes_with_its_body(Session, artifacts):
    from mandacaru.src.database import models

    with Session() as s:
        _job(s, "paste-1", 31, kind="paste", target="")
        _job(s, "paste-url", 31, kind="paste", target="https://cdn.example/app.js")
        _body(s, "c" * 64, days_seen=31)
        _occurrence(s, "paste-1", "c" * 64)
        s.commit()

    _purge(Session, artifacts)

    with Session() as s:
        assert s.query(models.ScanJob).count() == 0
        assert s.query(models.ScriptBody).count() == 0
        text = s.get(models.ExpiredScan, "paste-1")
        url = s.get(models.ExpiredScan, "paste-url")
    assert (text.kind, text.target_url) == ("paste", None)
    assert (url.kind, url.target_url) == ("paste", "https://cdn.example/app.js")


def test_each_purged_job_leaves_a_record_with_its_options(Session, artifacts):
    from mandacaru.src.database import models

    with Session() as s:
        _job(s, "survey", 40, kind="site", site_host="shop.example",
             metadata={"kind": "site", "site": {"checkout": {"state": "ran"}, "wordpress": {"mode": "broad"}}})
        _job(s, "plain-survey", 40, kind="site", metadata={"kind": "site", "site": {"checkout": None}})
        _job(s, "probe", 40, profile="mobile-ios",
             metadata={"variants": [{"profile": "mobile-ios"}, {"profile": "default"}]})
        _job(s, "probe-single", 40, metadata={"variants": []})
        s.commit()

    _purge(Session, artifacts)

    with Session() as s:
        records = {r.id: r for r in s.query(models.ExpiredScan)}
    assert set(records) == {"survey", "plain-survey", "probe", "probe-single"}
    survey = records["survey"]
    assert (survey.kind, survey.target_url, survey.site_host, survey.checkout) == \
        ("site", "https://shop.example/", "shop.example", True)
    assert survey.wordpress_mode == "broad"
    assert records["plain-survey"].wordpress_mode == "passive"
    assert records["plain-survey"].checkout is False
    assert (records["probe"].compare, records["probe"].profile) == (True, "mobile-ios")
    assert records["probe-single"].compare is False
    assert survey.created_at is not None and survey.expired_at is not None


def test_an_expired_record_older_than_a_year_is_deleted(Session, artifacts):
    from mandacaru.src.database import models

    with Session() as s:
        s.add(models.ExpiredScan(id="ancient", kind="url", expired_at=NOW - timedelta(days=366)))
        s.add(models.ExpiredScan(id="recent", kind="url", expired_at=NOW - timedelta(days=200)))
        s.commit()

    _purge(Session, artifacts)

    with Session() as s:
        assert [r.id for r in s.query(models.ExpiredScan)] == ["recent"]


def test_folders_with_no_job_go_on_the_first_run_only(Session, artifacts):
    with Session() as s:
        _job(s, "kept", 1)
        s.commit()
    kept = _folder(artifacts, "kept")
    stray = _folder(artifacts, "stray-job")
    (artifacts / "README.txt").write_text("not a folder")

    _purge(Session, artifacts)
    assert stray.exists()
    _purge(Session, artifacts, first_run=True)
    assert not stray.exists()
    assert kept.exists()
    assert (artifacts / "README.txt").exists()


def test_a_job_still_running_after_30_days_is_deleted_too(Session, artifacts):
    from mandacaru.src.database import models

    with Session() as s:
        _job(s, "stuck", 31, status="running")
        s.commit()

    assert _purge(Session, artifacts) == 1

    with Session() as s:
        assert s.query(models.ScanJob).count() == 0


def test_purging_a_job_deletes_its_client_scans(Session, artifacts):
    from mandacaru.src.database import models

    with Session() as s:
        s.add(models.ApiClient(id="client-1", name="qr-proxy", key_prefix="0a1b2c3d", key_hash="f" * 64))
        _job(s, "old", 35)
        s.flush()
        s.add(models.ClientScan(client_id="client-1", job_id="old"))
        s.commit()

    assert _purge(Session, artifacts) == 1

    with Session() as s:
        assert s.query(models.ClientScan).count() == 0
        assert [c.name for c in s.query(models.ApiClient)] == ["qr-proxy"]


def test_the_purge_works_in_batches(Session, artifacts, monkeypatch):
    from mandacaru.src.api import retention
    from mandacaru.src.database import models

    monkeypatch.setattr(retention, "BATCH", 2)
    with Session() as s:
        for n in range(5):
            _job(s, f"old-{n}", 40)
        s.commit()

    assert _purge(Session, artifacts) == 5

    with Session() as s:
        assert s.query(models.ScanJob).count() == 0
        assert s.query(models.ExpiredScan).count() == 5
