import os
import re
from dataclasses import dataclass, field
from typing import Dict, List


class SettingsError(Exception):
    """Raised when required settings are missing or invalid."""


ALLOWED_KURO_SOURCES = {"android", "ios", "h5"}
DEFAULT_KURO_DEVCODE = "2fba3859fe9bfe9099f2696b8648c2c6"
DEFAULT_KURO_SOURCE = "android"
DEFAULT_KURO_VERSION = "2.2.0"
DEFAULT_KURO_VERSION_CODE = "2200"
DEFAULT_KURO_EXPIRE_WARN_DAYS = 7
DEFAULT_KURO_MAX_AGE_WARN_DAYS = 60

_HEADER_VALUE_RE = re.compile(r"^[A-Za-z0-9._-]{8,128}$")


def parse_bool(value: str) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def parse_int(value: str, default: int, min_value: int = 0) -> int:
    trimmed = str(value).strip()
    if not trimmed:
        return default
    try:
        parsed = int(trimmed)
    except ValueError as exc:
        raise SettingsError(f"Invalid integer setting value: {value!r}") from exc
    if parsed < min_value:
        raise SettingsError(f"Setting value must be >= {min_value}, got {parsed}.")
    return parsed


def validate_header_value(value: str, name: str) -> str:
    trimmed = str(value).strip()
    if not trimmed:
        return ""
    if not _HEADER_VALUE_RE.fullmatch(trimmed):
        raise SettingsError(
            f"{name} must be 8-128 characters using only letters, digits, '.', '_' or '-'."
        )
    return trimmed


def build_kuro_headers(
    token: str = "",
    devcode: str = DEFAULT_KURO_DEVCODE,
    distinct_id: str = "",
    source: str = DEFAULT_KURO_SOURCE,
) -> Dict[str, str]:
    """Build Kurobbs HTTP headers tailored to the configured client source."""
    normalized_source = (source or DEFAULT_KURO_SOURCE).strip().lower()
    if normalized_source not in ALLOWED_KURO_SOURCES:
        allowed = ", ".join(sorted(ALLOWED_KURO_SOURCES))
        raise SettingsError(
            f"Unsupported KURO_SOURCE {source!r}; expected one of: {allowed}"
        )

    effective_devcode = (devcode or "").strip() or DEFAULT_KURO_DEVCODE

    if normalized_source == "android":
        headers = {
            "osversion": "Android",
            "devcode": effective_devcode,
            "countrycode": "CN",
            "ip": "10.0.2.233",
            "model": "2211133C",
            "source": "android",
            "lang": "zh-Hans",
            "version": DEFAULT_KURO_VERSION,
            "versioncode": DEFAULT_KURO_VERSION_CODE,
            "content-type": "application/x-www-form-urlencoded; charset=utf-8",
            "accept-encoding": "gzip",
            "user-agent": "okhttp/3.11.0",
        }
    elif normalized_source == "ios":
        headers = {
            "osversion": "iOS",
            "devcode": effective_devcode,
            "countrycode": "CN",
            "source": "ios",
            "lang": "zh-Hans",
            "version": DEFAULT_KURO_VERSION,
            "versioncode": DEFAULT_KURO_VERSION_CODE,
            "content-type": "application/x-www-form-urlencoded; charset=utf-8",
            "accept-encoding": "gzip",
            "user-agent": f"KuroGameBox/{DEFAULT_KURO_VERSION}",
        }
    else:
        headers = {
            "devcode": effective_devcode,
            "source": "h5",
            "lang": "zh-Hans",
            "content-type": "application/x-www-form-urlencoded; charset=utf-8",
            "origin": "https://www.kurobbs.com",
            "referer": "https://www.kurobbs.com/",
            "user-agent": (
                "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
            ),
        }

    if distinct_id:
        headers["distinct_id"] = distinct_id
    if token:
        headers["token"] = token
    return headers


@dataclass
class Settings:
    token: str
    debug: bool = False
    skyland_tokens: List[str] = field(default_factory=list)
    kuro_devcode: str = DEFAULT_KURO_DEVCODE
    kuro_distinct_id: str = ""
    kuro_source: str = DEFAULT_KURO_SOURCE
    kuro_expire_warn_days: int = DEFAULT_KURO_EXPIRE_WARN_DAYS
    kuro_max_age_warn_days: int = DEFAULT_KURO_MAX_AGE_WARN_DAYS

    @classmethod
    def load(cls) -> "Settings":
        token = (os.getenv("TOKEN") or "").strip()
        if not token:
            raise SettingsError("TOKEN is required but missing.")

        skyland_raw = os.getenv("SKYLAND_TOKEN", "")
        skyland_tokens = [
            t.strip() for t in skyland_raw.split(",") if t.strip()
        ]

        kuro_devcode = validate_header_value(
            os.getenv("KURO_DEVCODE", ""), "KURO_DEVCODE"
        ) or DEFAULT_KURO_DEVCODE
        kuro_distinct_id = validate_header_value(
            os.getenv("KURO_DISTINCT_ID", ""), "KURO_DISTINCT_ID"
        )
        kuro_source = (
            os.getenv("KURO_SOURCE", "").strip().lower() or DEFAULT_KURO_SOURCE
        )
        if kuro_source not in ALLOWED_KURO_SOURCES:
            allowed = ", ".join(sorted(ALLOWED_KURO_SOURCES))
            raise SettingsError(
                f"KURO_SOURCE must be one of ({allowed}), got {kuro_source!r}."
            )

        kuro_expire_warn_days = parse_int(
            os.getenv("KURO_EXPIRE_WARN_DAYS", ""),
            default=DEFAULT_KURO_EXPIRE_WARN_DAYS,
            min_value=0,
        )
        kuro_max_age_warn_days = parse_int(
            os.getenv("KURO_MAX_AGE_WARN_DAYS", ""),
            default=DEFAULT_KURO_MAX_AGE_WARN_DAYS,
            min_value=0,
        )

        return cls(
            token=token,
            debug=parse_bool(os.getenv("DEBUG", "")),
            skyland_tokens=skyland_tokens,
            kuro_devcode=kuro_devcode,
            kuro_distinct_id=kuro_distinct_id,
            kuro_source=kuro_source,
            kuro_expire_warn_days=kuro_expire_warn_days,
            kuro_max_age_warn_days=kuro_max_age_warn_days,
        )

    def sensitive_values(self) -> List[str]:
        """Values that should be redacted from logs."""
        values = [self.token] + self.skyland_tokens
        if self.kuro_distinct_id:
            values.append(self.kuro_distinct_id)
        if self.kuro_devcode and self.kuro_devcode != DEFAULT_KURO_DEVCODE:
            values.append(self.kuro_devcode)
        return values
