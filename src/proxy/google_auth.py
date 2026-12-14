"""Verify the Google ID token the QR app signs in with."""
from typing import Dict, List

import requests
from google.auth import exceptions as g_exceptions
from google.auth.transport import requests as g_requests
from google.oauth2 import id_token


class AuthError(Exception):
    """The token isn't a valid Google ID token for one of our OAuth clients."""


class Unavailable(Exception):
    """Google's signing keys couldn't be fetched; the token couldn't be checked."""


# One HTTP session for fetching Google's public keys, reused across requests.
_SESSION = requests.Session()


def verify_id_token(token: str, audiences: List[str]) -> Dict[str, object]:
    """Check signature, issuer, expiry and audience; returns `sub`, `email`, `email_verified`.

    Each configured OAuth client ID is tried in turn until one verifies. The email must be
    verified by Google.
    """
    request = g_requests.Request(session=_SESSION)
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
