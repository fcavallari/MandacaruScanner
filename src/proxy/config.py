"""The QR proxy's settings, read from the environment when `load_settings()` is called."""
import os
from dataclasses import dataclass
from typing import Tuple

_FALSE = {"0", "false", "no", "off"}


def _text(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def _list(name: str) -> Tuple[str, ...]:
    return tuple(part.strip() for part in os.getenv(name, "").split(",") if part.strip())


def _int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    return int(raw) if raw else default


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw not in _FALSE


@dataclass(frozen=True)
class Settings:
    mandacaru_api_base: str = "http://api:8000"
    mandacaru_client_key: str = ""
    google_client_ids: Tuple[str, ...] = ()
    package_name: str = ""
    cert_digests: Tuple[str, ...] = ()
    play_integrity_credentials: str = ""
    play_integrity_enforce: bool = True
    play_integrity_max_age_s: int = 300
    access_mode: str = "allowlist"
    proxy_database_url: str = ""
    proxy_redis_url: str = ""
    ua_prefix: str = "MandacaruQRScanner/"
    scans_per_hour: int = 30
    scans_per_day: int = 200
    max_in_flight: int = 2
    requests_per_minute: int = 60
    retention_days: int = 30

    @property
    def google_ready(self) -> bool:
        """Sign-in can be checked: at least one OAuth client ID is set."""
        return bool(self.google_client_ids)

    @property
    def integrity_ready(self) -> bool:
        """Play Integrity can be checked: package, certificate digests and credentials are set."""
        return bool(self.package_name and self.cert_digests and self.play_integrity_credentials)


def load_settings() -> Settings:
    return Settings(
        mandacaru_api_base=_text("MANDACARU_API_BASE", "http://api:8000").rstrip("/") or "http://api:8000",
        mandacaru_client_key=_text("MANDACARU_CLIENT_KEY"),
        google_client_ids=_list("QR_GOOGLE_CLIENT_IDS"),
        package_name=_text("QR_PACKAGE_NAME"),
        cert_digests=_list("QR_CERT_DIGESTS"),
        play_integrity_credentials=_text("PLAY_INTEGRITY_CREDENTIALS"),
        play_integrity_enforce=_bool("PLAY_INTEGRITY_ENFORCE", True),
        play_integrity_max_age_s=_int("PLAY_INTEGRITY_MAX_AGE_S", 300),
        access_mode=_text("QR_ACCESS_MODE", "allowlist").lower() or "allowlist",
        proxy_database_url=_text("PROXY_DATABASE_URL"),
        proxy_redis_url=_text("PROXY_REDIS_URL"),
        ua_prefix=_text("QR_UA_PREFIX", "MandacaruQRScanner/") or "MandacaruQRScanner/",
        scans_per_hour=_int("QR_SCANS_PER_HOUR", 30),
        scans_per_day=_int("QR_SCANS_PER_DAY", 200),
        max_in_flight=_int("QR_MAX_IN_FLIGHT", 2),
        requests_per_minute=_int("QR_REQUESTS_PER_MINUTE", 60),
        retention_days=_int("QR_RETENTION_DAYS", 30),
    )
