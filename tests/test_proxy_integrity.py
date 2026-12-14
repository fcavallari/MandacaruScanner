"""Google sign-in and Play Integrity checks for the QR proxy. Google is never called."""
import copy
import hashlib

import pytest

PKG = "xyz.wafflemakers.qrscanner"
URL = "https://Example.com/promo?code=ç&x=1 "
URL_HASH = hashlib.sha256(URL.encode("utf-8")).hexdigest()
NOW_MS = 1_765_627_200_000
MAX_AGE_MS = 300_000
DIGESTS = ["6a6a1474b5cbbb2b1aa57e0bc3", "otherDigest_-"]


def good_payload():
    return {
        "requestDetails": {
            "requestPackageName": PKG,
            "requestHash": URL_HASH,
            "timestampMillis": str(NOW_MS - 20_000),
        },
        "appIntegrity": {
            "appRecognitionVerdict": "PLAY_RECOGNIZED",
            "packageName": PKG,
            "certificateSha256Digest": ["6a6a1474b5cbbb2b1aa57e0bc3"],
            "versionCode": "7",
        },
        "deviceIntegrity": {"deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"]},
        "accountDetails": {"appLicensingVerdict": "LICENSED"},
    }


def run_check(payload):
    from mandacaru.src.proxy import integrity

    return integrity.check(payload, package=PKG, cert_digests=DIGESTS, expected_hash=URL_HASH,
                           now_ms=NOW_MS, max_age_ms=MAX_AGE_MS)


def test_a_good_payload_passes():
    assert run_check(good_payload()) is None


def test_request_hash_is_hex_sha256_of_the_exact_url():
    from mandacaru.src.proxy import integrity

    assert integrity.request_hash(URL) == URL_HASH
    assert integrity.request_hash("https://example.com/") == (
        "0f115db062b7c0dd030b16878c99dea5c354b49dc37b38eb8846179c7783e9d7")
    assert integrity.request_hash(URL.strip()) != URL_HASH


def _set(payload, path, value):
    section, field = path
    payload[section][field] = value


def _drop(payload, path):
    section, field = path
    del payload[section][field]


@pytest.mark.parametrize("change, reason", [
    (lambda p: _set(p, ("requestDetails", "requestPackageName"), "com.evil.app"), "wrong_package"),
    (lambda p: _set(p, ("appIntegrity", "packageName"), "com.evil.app"), "wrong_package"),
    (lambda p: _drop(p, ("requestDetails", "requestPackageName")), "wrong_package"),
    (lambda p: _drop(p, ("appIntegrity", "packageName")), "wrong_package"),
    (lambda p: _set(p, ("requestDetails", "requestHash"),
                    hashlib.sha256(b"https://example.com/other").hexdigest()), "request_hash_mismatch"),
    (lambda p: _drop(p, ("requestDetails", "requestHash")), "request_hash_mismatch"),
    (lambda p: _set(p, ("requestDetails", "requestHash"), "é" * 64), "request_hash_mismatch"),
    (lambda p: _set(p, ("requestDetails", "timestampMillis"), str(NOW_MS - MAX_AGE_MS - 1)), "stale"),
    (lambda p: _set(p, ("requestDetails", "timestampMillis"), str(NOW_MS + 61_000)), "stale"),
    (lambda p: _set(p, ("requestDetails", "timestampMillis"), "not-a-number"), "stale"),
    (lambda p: _drop(p, ("requestDetails", "timestampMillis")), "stale"),
    (lambda p: _set(p, ("appIntegrity", "appRecognitionVerdict"), "UNRECOGNIZED_VERSION"),
     "app_not_recognized"),
    (lambda p: _drop(p, ("appIntegrity", "appRecognitionVerdict")), "app_not_recognized"),
    (lambda p: _set(p, ("appIntegrity", "certificateSha256Digest"), ["someoneElsesKey"]),
     "wrong_certificate"),
    (lambda p: _drop(p, ("appIntegrity", "certificateSha256Digest")), "wrong_certificate"),
    (lambda p: _set(p, ("deviceIntegrity", "deviceRecognitionVerdict"), ["MEETS_BASIC_INTEGRITY"]),
     "device_integrity"),
    (lambda p: _drop(p, ("deviceIntegrity", "deviceRecognitionVerdict")), "device_integrity"),
], ids=[
    "request_package", "app_package", "request_package_missing", "app_package_missing",
    "hash_changed", "hash_missing", "hash_not_ascii",
    "too_old", "too_far_ahead", "timestamp_unreadable", "timestamp_missing",
    "unrecognized_version", "recognition_missing",
    "other_certificate", "certificate_missing",
    "basic_only", "device_verdict_missing",
])
def test_one_bad_field_fails_with_its_reason(change, reason):
    payload = copy.deepcopy(good_payload())
    change(payload)
    assert run_check(payload) == reason


@pytest.mark.parametrize("section, reason", [
    ("requestDetails", "wrong_package"),
    ("appIntegrity", "wrong_package"),
    ("deviceIntegrity", "device_integrity"),
])
def test_a_missing_section_fails_with_its_reason(section, reason):
    payload = good_payload()
    del payload[section]
    assert run_check(payload) == reason


def test_a_fresh_timestamp_inside_the_future_allowance_passes():
    payload = good_payload()
    payload["requestDetails"]["timestampMillis"] = str(NOW_MS + 59_000)
    assert run_check(payload) is None


def test_verify_id_token_maps_errors(monkeypatch):
    from google.auth import exceptions as g_exceptions
    from google.oauth2 import id_token

    from mandacaru.src.proxy import google_auth

    calls = []

    def answer_with(outcomes):
        def fake_verify(token, request, audience=None, clock_skew_in_seconds=0):
            calls.append(audience)
            outcome = outcomes[audience]
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        return fake_verify

    claims = {"iss": "https://accounts.google.com", "sub": "1122334455",
              "email": "tester@example.com", "email_verified": True, "aud": "b"}

    monkeypatch.setattr(id_token, "verify_oauth2_token",
                        answer_with({"a": ValueError("Token has wrong audience")}))
    with pytest.raises(google_auth.AuthError):
        google_auth.verify_id_token("tok", ["a"])

    monkeypatch.setattr(id_token, "verify_oauth2_token",
                        answer_with({"a": g_exceptions.GoogleAuthError("Wrong issuer")}))
    with pytest.raises(google_auth.AuthError):
        google_auth.verify_id_token("tok", ["a"])

    monkeypatch.setattr(id_token, "verify_oauth2_token",
                        answer_with({"a": g_exceptions.TransportError("certs unreachable")}))
    with pytest.raises(google_auth.Unavailable):
        google_auth.verify_id_token("tok", ["a"])

    unverified = dict(claims, email_verified=False)
    monkeypatch.setattr(id_token, "verify_oauth2_token", answer_with({"a": unverified}))
    with pytest.raises(google_auth.AuthError):
        google_auth.verify_id_token("tok", ["a"])

    calls.clear()
    monkeypatch.setattr(id_token, "verify_oauth2_token",
                        answer_with({"a": ValueError("Token has wrong audience"), "b": claims}))
    assert google_auth.verify_id_token("tok", ["a", "b"]) == {
        "sub": "1122334455", "email": "tester@example.com", "email_verified": True}
    assert calls == ["a", "b"]

    with pytest.raises(google_auth.AuthError):
        google_auth.verify_id_token("tok", [])


def test_google_keys_are_fetched_once_per_max_age():
    from types import SimpleNamespace

    from mandacaru.src.proxy import google_auth

    now = [1000.0]
    calls = []

    def inner(url, method="GET", body=None, headers=None, timeout=None, **kwargs):
        calls.append((url, timeout))
        cache = "public, max-age=600" if "certs" in url else "no-store"
        return SimpleNamespace(status=200, data=b"{}", headers={"Cache-Control": cache})

    request = google_auth.CachingRequest(inner, clock=lambda: now[0])
    for _ in range(5):
        request("https://www.googleapis.com/oauth2/v1/certs", method="GET")
    assert calls == [("https://www.googleapis.com/oauth2/v1/certs", google_auth.TIMEOUT_S)]

    now[0] += 601  # past max-age: fetched again
    request("https://www.googleapis.com/oauth2/v1/certs", method="GET")
    assert len(calls) == 2

    request("https://example.com/other", method="GET")  # no max-age: never kept
    request("https://example.com/other", method="GET")
    assert len(calls) == 4


def test_failed_google_key_fetch_is_not_kept():
    from types import SimpleNamespace

    from mandacaru.src.proxy import google_auth

    answers = [SimpleNamespace(status=503, data=b"", headers={"Cache-Control": "max-age=600"}),
               SimpleNamespace(status=200, data=b"{}", headers={"Cache-Control": "max-age=600"})]
    calls = []

    def inner(url, **kwargs):
        calls.append(url)
        return answers[len(calls) - 1]

    request = google_auth.CachingRequest(inner, clock=lambda: 0.0)
    assert request("https://www.googleapis.com/oauth2/v1/certs").status == 503
    assert request("https://www.googleapis.com/oauth2/v1/certs").status == 200
    assert request("https://www.googleapis.com/oauth2/v1/certs").status == 200
    assert len(calls) == 2


class FakeResponse:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self._body = body

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


@pytest.fixture
def fake_google(monkeypatch):
    """Stand-ins for the service-account loader and AuthorizedSession, at google-auth's boundary."""
    from google.auth.transport import requests as g_requests
    from google.oauth2 import service_account

    from mandacaru.src.proxy import integrity

    state = {"loads": [], "posts": [], "reply": None}

    def from_file(path, scopes=None):
        state["loads"].append((path, list(scopes or [])))
        return object()

    class FakeSession:
        def __init__(self, credentials):
            self.credentials = credentials

        def post(self, url, json=None, timeout=None):
            state["posts"].append((url, json, timeout))
            reply = state["reply"]
            if isinstance(reply, Exception):
                raise reply
            return reply

    monkeypatch.setattr(service_account.Credentials, "from_service_account_file", from_file)
    monkeypatch.setattr(g_requests, "AuthorizedSession", FakeSession)
    integrity._session_for.cache_clear()
    yield state
    integrity._session_for.cache_clear()


def test_decode_posts_the_token_and_maps_answers(fake_google):
    import requests
    from google.auth import exceptions as g_exceptions

    from mandacaru.src.proxy import integrity

    payload = good_payload()
    fake_google["reply"] = FakeResponse(200, {"tokenPayloadExternal": payload})
    assert integrity.decode("tok-123", PKG, "/run/secrets/pi.json") == payload
    assert fake_google["loads"] == [
        ("/run/secrets/pi.json", ["https://www.googleapis.com/auth/playintegrity"])]
    assert fake_google["posts"] == [(
        "https://playintegrity.googleapis.com/v1/" + PKG + ":decodeIntegrityToken",
        {"integrity_token": "tok-123"}, 10)]

    fake_google["reply"] = FakeResponse(400, {"error": {"code": 400, "status": "INVALID_ARGUMENT"}})
    with pytest.raises(integrity.Invalid):
        integrity.decode("garbage", PKG, "/run/secrets/pi.json")

    for reply in (FakeResponse(503, {"error": {"code": 503}}),
                  FakeResponse(500, ValueError("not json")),
                  FakeResponse(403, {"error": {"code": 403}}),
                  FakeResponse(200, {}),
                  requests.ConnectionError("reset"),
                  g_exceptions.RefreshError("token refresh failed")):
        fake_google["reply"] = reply
        with pytest.raises(integrity.Unavailable):
            integrity.decode("tok-123", PKG, "/run/secrets/pi.json")
