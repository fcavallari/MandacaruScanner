"""Decode and check Play Integrity tokens (standard requests) for the QR app.

The app asks for a token whose `requestHash` is `request_hash(url)` of the URL it submits; the
proxy decodes it through Google's Play Integrity API and `check()` reads the verdict. Field names
follow Google's "Integrity verdicts" reference and the API's discovery document
(`decodeIntegrityToken`: POST, scope `playintegrity`, response `tokenPayloadExternal`;
`timestampMillis` is an int64 sent as a JSON string; `certificateSha256Digest` is a list of
URL-safe base64 digests, compared as given in the settings).
"""
import functools
import hashlib
from typing import Any, Dict, List, Optional

import requests
from google.auth import exceptions as g_exceptions
from google.auth.transport import requests as g_requests
from google.oauth2 import service_account

SCOPE = "https://www.googleapis.com/auth/playintegrity"
DECODE_URL = "https://playintegrity.googleapis.com/v1/{package}:decodeIntegrityToken"
TIMEOUT_S = 10
# How far ahead of our clock a token's timestamp may be (the phone's clock can run fast).
FUTURE_ALLOWANCE_MS = 60_000


class Invalid(Exception):
    """Google refused the token as malformed or not ours (HTTP 400)."""


class Unavailable(Exception):
    """The token couldn't be decoded: network, credentials, or a Google-side error."""


def request_hash(url: str) -> str:
    """Lowercase hex SHA-256 of the URL exactly as the app sent it."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


@functools.lru_cache(maxsize=4)
def _session_for(credentials_path: str):
    credentials = service_account.Credentials.from_service_account_file(
        credentials_path, scopes=[SCOPE])
    return g_requests.AuthorizedSession(credentials)


def decode(token: str, package: str, credentials_path: str) -> Dict[str, Any]:
    """Decode an integrity token through Google; returns the token payload."""
    try:
        session = _session_for(credentials_path)
        response = session.post(DECODE_URL.format(package=package),
                                json={"integrity_token": token}, timeout=TIMEOUT_S)
    except (requests.RequestException, g_exceptions.GoogleAuthError, OSError, ValueError) as exc:
        raise Unavailable("couldn't reach the Play Integrity API") from exc
    if response.status_code == 400:
        raise Invalid("Play Integrity token refused")
    if response.status_code != 200:
        raise Unavailable("Play Integrity API answered " + str(response.status_code))
    try:
        body = response.json()
    except ValueError as exc:
        raise Unavailable("Play Integrity API sent no JSON") from exc
    payload = body.get("tokenPayloadExternal") if isinstance(body, dict) else None
    if not isinstance(payload, dict):
        raise Unavailable("Play Integrity API sent no token payload")
    return payload


def _section(payload: Any, name: str) -> Dict[str, Any]:
    value = payload.get(name) if isinstance(payload, dict) else None
    return value if isinstance(value, dict) else {}


def check(payload: Dict[str, Any], *, package: str, cert_digests: List[str], expected_hash: str,
          now_ms: int, max_age_ms: int) -> Optional[str]:
    """None when the verdict passes, else the first failing reason.

    A missing field fails with that field's reason.
    """
    details = _section(payload, "requestDetails")
    app = _section(payload, "appIntegrity")
    device = _section(payload, "deviceIntegrity")

    if details.get("requestPackageName") != package or app.get("packageName") != package:
        return "wrong_package"

    # The hash is no secret (anyone can hash the URL), so a plain comparison is enough; it
    # also takes whatever text a tampered client put there without raising.
    if details.get("requestHash") != expected_hash:
        return "request_hash_mismatch"

    try:
        stamp = int(details["timestampMillis"])
    except (KeyError, TypeError, ValueError):
        return "stale"
    if stamp < now_ms - max_age_ms or stamp > now_ms + FUTURE_ALLOWANCE_MS:
        return "stale"

    if app.get("appRecognitionVerdict") != "PLAY_RECOGNIZED":
        return "app_not_recognized"

    digests = app.get("certificateSha256Digest")
    if not isinstance(digests, list) or not any(
            isinstance(d, str) and d in cert_digests for d in digests):
        return "wrong_certificate"

    verdicts = device.get("deviceRecognitionVerdict")
    if not isinstance(verdicts, list) or "MEETS_DEVICE_INTEGRITY" not in verdicts:
        return "device_integrity"

    return None
