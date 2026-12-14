"""The proxy's client for Mandacaru's `/v1` API, called with the proxy's own client key.

Every answer comes back as an `UpstreamReply`; nothing here raises for a network problem. When
Mandacaru can't be reached, times out, or answers with no JSON from a 5xx (an error page from
the web server in front of a stopped API), the reply is `503 upstream_unavailable` with a
30-second Retry-After, so the app is told to try again rather than seeing a 500.
"""
from dataclasses import dataclass
from typing import Any, Dict, Optional
from urllib.parse import quote

import requests

TIMEOUT_S = 10
RETRY_S = 30


@dataclass(frozen=True)
class UpstreamReply:
    status: int
    body: Dict[str, Any]
    retry_after: Optional[int]


def _unavailable() -> UpstreamReply:
    return UpstreamReply(503, {"detail": "upstream_unavailable"}, RETRY_S)


def _retry_after(value: Optional[str]) -> Optional[int]:
    try:
        return max(0, int(str(value).strip()))
    except (TypeError, ValueError):
        return None


class Upstream:
    def __init__(self, base: str, key: str) -> None:
        self._base = base.rstrip("/")
        self._headers = {"Authorization": "Bearer " + key, "Accept": "application/json"}
        self._session = requests.Session()

    def submit(self, url: str) -> UpstreamReply:
        return self._call("POST", "/v1/scans", json={"url": url})

    def get(self, scan_id: str) -> UpstreamReply:
        return self._call("GET", "/v1/scans/" + quote(scan_id, safe=""))

    def _call(self, method: str, path: str, **kwargs: Any) -> UpstreamReply:
        try:
            response = self._session.request(method, self._base + path, headers=self._headers,
                                             timeout=TIMEOUT_S, **kwargs)
        except requests.RequestException:
            return _unavailable()
        try:
            body = response.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            if response.status_code >= 500:
                return _unavailable()
            body = {}
        return UpstreamReply(response.status_code, body,
                             _retry_after(response.headers.get("Retry-After")))
