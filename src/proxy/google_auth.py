"""Verify the Google ID token the QR app signs in with."""
import re
import threading
import time
from typing import Callable, Dict, List, Tuple

import requests
from google.auth import exceptions as g_exceptions
from google.auth.transport import requests as g_requests
from google.oauth2 import id_token

# A slow Google must not hold a request thread for google-auth's 120 s default.
TIMEOUT_S = 5
_MAX_AGE = re.compile(r"max-age=(\d+)")


class AuthError(Exception):
    """The token isn't a valid Google ID token for one of our OAuth clients."""


class Unavailable(Exception):
    """Google's signing keys couldn't be fetched; the token couldn't be checked."""


def _max_age(response) -> int:
    headers = getattr(response, "headers", None) or {}
    for name, value in headers.items():
        if name.lower() == "cache-control":
            found = _MAX_AGE.search(str(value))
            return int(found.group(1)) if found else 0
    return 0


class CachingRequest:
    """google-auth's transport request with a short timeout, keeping a successful GET for as
    long as its Cache-Control max-age allows. google-auth fetches Google's signing keys on every
    verify call; without this, every /qr request (garbage tokens included) costs a round trip to
    Google before any limit applies. A response without a max-age isn't kept."""

    def __init__(self, inner: Callable, clock: Callable[[], float] = time.monotonic) -> None:
        self._inner = inner
        self._clock = clock
        self._lock = threading.Lock()
        self._kept: Dict[str, Tuple[float, object]] = {}

    def __call__(self, url, method="GET", body=None, headers=None, timeout=TIMEOUT_S, **kwargs):
        if method != "GET" or body is not None:
            return self._inner(url, method=method, body=body, headers=headers, timeout=timeout,
                               **kwargs)
        now = self._clock()
        with self._lock:
            kept = self._kept.get(url)
        if kept is not None and kept[0] > now:
            return kept[1]
        response = self._inner(url, method=method, headers=headers, timeout=timeout, **kwargs)
        max_age = _max_age(response)
        if response.status == 200 and max_age > 0:
            with self._lock:
                self._kept[url] = (now + max_age, response)
        return response


# One HTTP session and one key cache for fetching Google's public keys, shared by all requests.
_SESSION = requests.Session()
_REQUEST = CachingRequest(g_requests.Request(session=_SESSION))


def verify_id_token(token: str, audiences: List[str]) -> Dict[str, object]:
    """Check signature, issuer, expiry and audience; returns `sub`, `email`, `email_verified`.

    Each configured OAuth client ID is tried in turn until one verifies (the signing keys are
    fetched once and kept, see `CachingRequest`). The email must be verified by Google.
    """
    request = _REQUEST
    for audience in audiences:
        try:
            claims = id_token.verify_oauth2_token(token, request, audience)
        except g_exceptions.TransportError as exc:
            raise Unavailable("couldn't reach Google to verify the sign-in") from exc
        except (ValueError, g_exceptions.GoogleAuthError):
            continue
        if not claims.get("sub"):
            raise AuthError("Google sign-in has no subject")
        if claims.get("email_verified") not in (True, "true"):
            raise AuthError("Google account email isn't verified")
        return {"sub": str(claims["sub"]), "email": claims.get("email"), "email_verified": True}
    raise AuthError("not a valid Google sign-in for this app")
