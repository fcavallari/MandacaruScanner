"""The QR proxy's own store: users, allow/block lists, scan ownership, and its CLI."""
import datetime

import pytest

NOW = datetime.datetime(2026, 12, 13, 12, 0, tzinfo=datetime.timezone.utc)


@pytest.fixture
def proxy_db(tmp_path):
    from mandacaru.src.proxy import store

    Session = store.make_sessionmaker("sqlite:///" + str(tmp_path / "proxy.db"))
    session = Session()
    try:
        yield session
    finally:
        session.close()


def test_settings_from_env(monkeypatch):
    from mandacaru.src.proxy import config

    for name in ("MANDACARU_API_BASE", "QR_GOOGLE_CLIENT_IDS", "QR_PACKAGE_NAME", "QR_CERT_DIGESTS",
                 "PLAY_INTEGRITY_CREDENTIALS", "PLAY_INTEGRITY_ENFORCE", "QR_ACCESS_MODE",
                 "QR_SCANS_PER_HOUR"):
        monkeypatch.delenv(name, raising=False)
    s = config.load_settings()
    assert s.mandacaru_api_base == "http://api:8000"
    assert s.play_integrity_enforce is True
    assert s.play_integrity_max_age_s == 300
    assert s.access_mode == "allowlist"
    assert s.ua_prefix == "MandacaruQRScanner/"
    assert (s.scans_per_hour, s.scans_per_day, s.max_in_flight, s.requests_per_minute,
            s.retention_days) == (30, 200, 2, 60, 30)
    assert s.google_ready is False and s.integrity_ready is False

    monkeypatch.setenv("QR_GOOGLE_CLIENT_IDS", " a.apps.googleusercontent.com, ,b.apps.googleusercontent.com ")
    monkeypatch.setenv("QR_PACKAGE_NAME", "xyz.wafflemakers.qr")
    monkeypatch.setenv("QR_CERT_DIGESTS", "digestOne,digestTwo")
    monkeypatch.setenv("PLAY_INTEGRITY_CREDENTIALS", "/run/secrets/pi.json")
    monkeypatch.setenv("PLAY_INTEGRITY_ENFORCE", "false")
    monkeypatch.setenv("QR_SCANS_PER_HOUR", "5")
    s = config.load_settings()
    assert s.google_client_ids == ("a.apps.googleusercontent.com", "b.apps.googleusercontent.com")
    assert s.cert_digests == ("digestOne", "digestTwo")
    assert s.play_integrity_enforce is False
    assert s.scans_per_hour == 5
    assert s.google_ready is True and s.integrity_ready is True


def test_allowlist_mode_admits_only_listed_users(proxy_db):
    from mandacaru.src.proxy import store

    store.add_entry(proxy_db, "allow", "Tester@Example.com")
    store.add_entry(proxy_db, "allow", "1122334455")
    proxy_db.commit()

    assert store.is_allowed(proxy_db, "allowlist", "999", "tester@example.COM") is True
    assert store.is_allowed(proxy_db, "allowlist", "1122334455", "other@example.com") is True
    assert store.is_allowed(proxy_db, "allowlist", "777", "stranger@example.com") is False
    assert store.is_allowed(proxy_db, "allowlist", "777", None) is False


def test_block_beats_allow_and_open_mode(proxy_db):
    from mandacaru.src.proxy import store

    store.add_entry(proxy_db, "allow", "abuser@example.com")
    store.add_entry(proxy_db, "block", "abuser@example.com")
    store.add_entry(proxy_db, "block", "5550001")
    proxy_db.commit()

    assert store.is_allowed(proxy_db, "allowlist", "123", "abuser@example.com") is False
    assert store.is_allowed(proxy_db, "open", "123", "Abuser@example.com") is False
    assert store.is_allowed(proxy_db, "open", "5550001", "fresh@example.com") is False
    assert store.is_allowed(proxy_db, "open", "424242", "anyone@example.com") is True


def test_delete_user_keeps_allow_and_block_entries(proxy_db):
    from mandacaru.src.proxy import store

    store.touch_user(proxy_db, "sub-1", "one@example.com", NOW)
    store.own(proxy_db, "sub-1", "scan-a", "https://a.example/", NOW)
    store.own(proxy_db, "sub-2", "scan-b", "https://b.example/", NOW)
    store.add_entry(proxy_db, "allow", "one@example.com")
    store.add_entry(proxy_db, "block", "sub-1")
    proxy_db.commit()

    store.delete_user(proxy_db, "sub-1")
    proxy_db.commit()

    assert proxy_db.query(store.User).filter_by(sub="sub-1").count() == 0
    assert store.owns(proxy_db, "sub-1", "scan-a") is None
    assert store.owns(proxy_db, "sub-2", "scan-b") is not None
    entries = {(e.kind, e.value) for e in proxy_db.query(store.AccessEntry).all()}
    assert entries == {("allow", "one@example.com"), ("block", "sub-1")}


def test_touch_user_records_first_and_last_seen(proxy_db):
    from mandacaru.src.proxy import store

    later = NOW + datetime.timedelta(hours=3)
    store.touch_user(proxy_db, "sub-1", "one@example.com", NOW)
    proxy_db.commit()
    user = store.touch_user(proxy_db, "sub-1", "renamed@example.com", later)
    proxy_db.commit()

    assert proxy_db.query(store.User).count() == 1
    assert user.email == "renamed@example.com"
    assert user.first_seen.replace(tzinfo=None) == NOW.replace(tzinfo=None)
    assert user.last_seen.replace(tzinfo=None) == later.replace(tzinfo=None)


def test_in_flight_ignores_finished_and_stale_rows(proxy_db):
    from mandacaru.src.proxy import store

    store.own(proxy_db, "sub-1", "fresh-1", "https://a.example/", NOW - datetime.timedelta(minutes=1))
    store.own(proxy_db, "sub-1", "fresh-2", "https://b.example/", NOW - datetime.timedelta(minutes=14))
    store.own(proxy_db, "sub-1", "done", "https://c.example/", NOW - datetime.timedelta(minutes=2))
    store.own(proxy_db, "sub-1", "stale", "https://d.example/", NOW - datetime.timedelta(minutes=16))
    store.own(proxy_db, "sub-2", "other-user", "https://e.example/", NOW)
    store.mark_finished(proxy_db, "sub-1", "done")
    proxy_db.commit()

    assert store.in_flight(proxy_db, "sub-1", NOW) == 2
    assert store.owns(proxy_db, "sub-1", "done").finished is True


def test_own_twice_is_one_row(proxy_db):
    from mandacaru.src.proxy import store

    store.own(proxy_db, "sub-1", "scan-a", "https://a.example/", NOW)
    proxy_db.commit()
    store.own(proxy_db, "sub-1", "scan-a", "https://a.example/", NOW + datetime.timedelta(minutes=1))
    proxy_db.commit()

    assert proxy_db.query(store.OwnedScan).count() == 1
    row = store.owns(proxy_db, "sub-1", "scan-a")
    assert row.url == "https://a.example/"
    assert store.owns(proxy_db, "sub-2", "scan-a") is None


def test_purge_drops_ownership_older_than_30_days(proxy_db):
    from mandacaru.src.proxy import store

    store.touch_user(proxy_db, "sub-1", "one@example.com", NOW - datetime.timedelta(days=40))
    store.own(proxy_db, "sub-1", "old", "https://a.example/", NOW - datetime.timedelta(days=31))
    store.own(proxy_db, "sub-1", "recent", "https://b.example/", NOW - datetime.timedelta(days=29))
    proxy_db.commit()

    assert store.purge(proxy_db, NOW, 30) == 1
    proxy_db.commit()

    assert store.owns(proxy_db, "sub-1", "old") is None
    assert store.owns(proxy_db, "sub-1", "recent") is not None
    assert proxy_db.query(store.User).filter_by(sub="sub-1").count() == 1


def test_cli_allow_list_remove(tmp_path, monkeypatch, capsys):
    from mandacaru.src.proxy import cli

    monkeypatch.setenv("PROXY_DATABASE_URL", "sqlite:///" + str(tmp_path / "cli.db"))

    assert cli.main(["allow", "Tester@Example.com"]) == 0
    assert cli.main(["block", "5550001"]) == 0
    capsys.readouterr()

    assert cli.main(["list"]) == 0
    out = capsys.readouterr().out
    assert "allow\ttester@example.com" in out
    assert "block\t5550001" in out

    assert cli.main(["remove", "tester@example.com"]) == 0
    assert cli.main(["unblock", "5550001"]) == 0
    capsys.readouterr()
    assert cli.main(["list"]) == 0
    out = capsys.readouterr().out
    assert "tester@example.com" not in out
    assert "5550001" not in out
