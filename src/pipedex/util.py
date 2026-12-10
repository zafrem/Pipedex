from __future__ import annotations

import hashlib
import json
import math
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from .errors import ValidationError

_SECRETS: set[str] = set()
_LOCK = threading.Lock()


def register_secret(value: str | None) -> None:
    """Remember a secret so redact() can strip it from any text we emit."""
    if value and len(value) >= 3:
        with _LOCK:
            _SECRETS.add(value)


def redact(text: str) -> str:
    with _LOCK:
        secrets = sorted(_SECRETS, key=len, reverse=True)
    for s in secrets:
        text = text.replace(s, "***")
    return text


SENSITIVE_KEYS = re.compile(r"(pass(word)?|secret|token|credential|api[_-]?key|sample|raw)", re.I)


def scrub(obj: Any) -> Any:
    """Mask sensitive values in structures destined for audit/log output (FR-AUD-12)."""
    if isinstance(obj, dict):
        return {k: ("***" if SENSITIVE_KEYS.search(str(k)) and v not in (None, "") else scrub(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [scrub(v) for v in obj]
    if isinstance(obj, str):
        return redact(obj)
    return obj


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def jdump(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def jload(s: str | None, default: Any = None) -> Any:
    if s is None or s == "":
        return default
    return json.loads(s)


def sha256(*parts: str) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(p.encode("utf-8"))
        h.update(b"\x1f")
    return h.hexdigest()


_DUR = re.compile(r"^\s*(\d+)\s*(d|day|days|w|wk|weeks?|m|mo|months?|y|yr|years?)\s*$", re.I)


def duration_days(text: str | None) -> int | None:
    """'5y' -> 1825, '90d' -> 90, '6 months' -> 180. None if unparsable/empty."""
    if text is None:
        return None
    t = str(text).strip().lower()
    if t in ("", "unknown"):
        return None
    if t in ("forever", "keep forever", "indefinite"):
        return 10 ** 9
    m = _DUR.match(t)
    if not m:
        raise ValidationError(f"cannot parse duration {text!r} (use e.g. 90d, 6mo, 5y)")
    n, unit = int(m.group(1)), m.group(2)
    if unit.startswith("d"):
        return n
    if unit.startswith("w"):
        return n * 7
    if unit.startswith("mo") or unit == "m":
        return n * 30
    return n * 365


def wilson(hits: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n <= 0:
        return (0.0, 1.0)
    p = hits / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def min_detectable_prevalence(n: int, confidence: float = 0.95) -> float | None:
    """Smallest prevalence p such that at least one hit is seen with the given
    probability in n independent samples: 1-(1-p)^n >= confidence."""
    if n <= 0:
        return None
    return 1 - (1 - confidence) ** (1.0 / n)


def mask_value(v: str) -> str:
    """Irreversible mask: keep at most first and last character (NFR-SEC-02)."""
    v = str(v)
    if len(v) <= 4:
        return "*" * len(v)
    return v[0] + "*" * (len(v) - 2) + v[-1]


def add_days(ts: str, days: int) -> str:
    return iso(parse_iso(ts) + timedelta(days=days))
