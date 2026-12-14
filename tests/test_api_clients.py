"""Client keys: how a key is made, stored as a hash, checked, rotated and revoked, and the admin CLI,
against a throwaway SQLite database."""
import hashlib
import re

import pytest
from sqlalchemy import create_engine
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker


@compiles(JSONB, "sqlite")
def _jsonb_as_json_on_sqlite(_type, _compiler, **_kw):
    return "JSON"


@pytest.fixture
def db(tmp_path, monkeypatch):
    """A fresh SQLite DB behind the session module, which the clients CLI opens at call time."""
    from mandacaru.src.database import models  # noqa: F401 - registers the tables on Base
    from mandacaru.src.database import session as db_session
    from mandacaru.src.database.session import Base

    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    monkeypatch.setattr(db_session, "SessionLocal", Session)
    monkeypatch.setattr(db_session, "init_db", lambda: None)  # the schema is made above
    yield engine, Session
    engine.dispose()


def _row(s, name):
    from mandacaru.src.database import models

    return s.query(models.ApiClient).filter_by(name=name).one()


def test_key_round_trip(db):
    from mandacaru.src.api.clients import authenticate, rotate_client

    _engine, Session = db
    with Session() as s:
        key = rotate_client(s, "qr-proxy")
        assert key.startswith("mk_")
        assert authenticate(s, key).name == "qr-proxy"

        _mk, prefix, secret = key.split("_", 2)
        row = _row(s, "qr-proxy")
        assert row.key_prefix == prefix
        assert row.key_hash == hashlib.sha256(key.encode()).hexdigest()
        assert secret not in row.key_hash


def test_bad_keys_are_refused(db):
    from mandacaru.src.api.clients import authenticate, revoke_client, rotate_client

    _engine, Session = db
    with Session() as s:
        key = rotate_client(s, "qr-proxy")
        prefix = key.split("_", 2)[1]
        revoked = rotate_client(s, "old-client")
        assert revoke_client(s, "old-client") is True

        wrong_secret = f"mk_{prefix}_{'A' * 43}"
        for bad in (None, "", "mk_x", "Bearer x", wrong_secret, revoked):
            assert authenticate(s, bad) is None, bad
        assert authenticate(s, key).name == "qr-proxy"


def test_rotate_replaces_the_old_key(db):
    from mandacaru.src.api.clients import authenticate, revoke_client, rotate_client

    _engine, Session = db
    with Session() as s:
        first = rotate_client(s, "qr-proxy")
        second = rotate_client(s, "qr-proxy")
        assert authenticate(s, first) is None
        assert authenticate(s, second).name == "qr-proxy"

        # Rotating a revoked client brings it back with the new key.
        revoke_client(s, "qr-proxy")
        third = rotate_client(s, "qr-proxy")
        assert authenticate(s, third).name == "qr-proxy"
        assert _row(s, "qr-proxy").revoked_at is None


def test_cli_create_refuses_an_existing_name(db, capsys):
    from mandacaru.src.api.clients import authenticate, main

    _engine, Session = db
    assert main(["create", "qr-proxy", "--key-only"]) == 0
    key = capsys.readouterr().out.strip()

    assert main(["create", "qr-proxy", "--key-only"]) == 1
    assert capsys.readouterr().out == ""
    with Session() as s:
        assert authenticate(s, key).name == "qr-proxy"  # the existing key was left alone


def test_cli_key_only_prints_just_the_key(db, capsys):
    from mandacaru.src.api.clients import authenticate, main

    _engine, Session = db
    assert main(["create", "qr-proxy", "--key-only"]) == 0
    created = capsys.readouterr().out
    assert re.fullmatch(r"mk_[0-9a-f]{8}_\S+\n", created)

    assert main(["rotate", "qr-proxy", "--key-only"]) == 0
    rotated = capsys.readouterr().out
    assert re.fullmatch(r"mk_[0-9a-f]{8}_\S+\n", rotated)
    with Session() as s:
        assert authenticate(s, rotated.strip()).name == "qr-proxy"
        assert authenticate(s, created.strip()) is None


def test_list_never_shows_hashes(db, capsys):
    from mandacaru.src.api.clients import list_clients, main, rotate_client

    _engine, Session = db
    with Session() as s:
        keys = {name: rotate_client(s, name) for name in ("qr-proxy", "partner")}
        hashes = {_row(s, name).key_hash for name in keys}
        listed = list_clients(s)

    assert sorted(c["name"] for c in listed) == ["partner", "qr-proxy"]
    assert {c["key_prefix"] for c in listed} == {k.split("_", 2)[1] for k in keys.values()}
    for client in listed:
        assert "key_hash" not in client
        assert not hashes & {str(v) for v in client.values()}

    assert main(["list"]) == 0
    out = capsys.readouterr().out
    assert "qr-proxy" in out and "partner" in out
    for name, key in keys.items():
        assert key.split("_", 2)[2] not in out
    for digest in hashes:
        assert digest not in out
