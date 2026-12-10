"""Shared schema, input validation and serialization."""
import argparse
import html
import ipaddress
import json
import os
import re
import tempfile
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from .ai_signals import NEW_STREAMS

ROOT = Path(__file__).resolve().parents[1]
NY_SSH = "cowrie-ny-sensor-01"
SSH_STREAMS = frozenset({"cowrie-hybrid", NY_SSH})
NY_RECEIPTS = "fetched-payloads-ny"
REDIS_STREAM = "redis-decoy-sg"
RECEIPT_STREAMS = frozenset({"fetched-payloads-sg", NY_RECEIPTS})
WEB_STREAMS = frozenset({"galah-ny", "web-decoy", "web-decoy-app"})
SERVICES = {**{stream: stream for stream in NEW_STREAMS}, "cowrie-hybrid": "cowrie-ssh", NY_SSH: "cowrie-ssh",
            REDIS_STREAM: "redis-decoy",
            "ollama-decoy": "ollama-decoy", "docker-decoy": "docker-decoy",
            **{stream: "cowrie-ssh" for stream in sorted(RECEIPT_STREAMS)},
            **{stream: stream for stream in sorted(WEB_STREAMS)}}
BATCH = re.compile(
    "(" + "|".join(map(re.escape, SERVICES))
    + r")-(\d{8})T\d{6}Z-s\d{20}-o\d{12}-[0-9a-f]{16}\.jsonl\.gz"
)
URL = re.compile(r"""(?i)\b(?:https?|ftp|tftp)://[^\s<>"'`|;$(){}&\\]+""")
DEFAULT_SITE = "https://feeds.kierangannon.net"


def day(value):
    try:
        parsed = date.fromisoformat(value)
        if parsed.isoformat() == value:
            return parsed
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected YYYY-MM-DD")


def midnight(value):
    return datetime.combine(value, time.min, UTC)


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("missing timestamp")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("timestamp has no timezone")
    return parsed.astimezone(UTC)


def utc(value):
    return value.isoformat(timespec="microseconds" if value.microsecond else "seconds").replace("+00:00", "Z")


def yesterday():
    return datetime.now(UTC).date() - timedelta(days=1)


def ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("invalid IP")
    parsed = ipaddress.ip_address(value)
    return getattr(parsed, "ipv4_mapped", None) or parsed


def defang(value):
    scheme, rest = value.split("://", 1)
    authority = re.split(r"[/#?]", rest, maxsplit=1)[0]
    hostport = authority.rsplit("@", 1)[-1]
    if hostport.startswith("["):
        host = hostport.partition("]")[0] + "]"
    else:
        host = hostport.partition(":")[0]
    left, dot, right = host.rpartition(".")
    safe_host = f"{left}[.]{right}" if dot and "[.]" not in host else host
    return {"http": "hxxp", "https": "hxxps", "ftp": "fxp", "tftp": "tftp"}[scheme.lower()] + "://" + safe_host + hostport[len(host):] + rest[len(authority):]


def trim_url(value):
    value = value.rstrip("),.")
    while value.endswith("]") and value.count("]") > value.count("["):
        value = value[:-1].rstrip("),.")
    return value


def urls(value):
    return {defang(trim_url(match.group())) for match in URL.finditer(value)}


def site_url(value=None):
    value = (value or os.getenv("SITE_BASE_URL") or DEFAULT_SITE).rstrip("/")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.query or parsed.fragment or not re.fullmatch(r"https?://[A-Za-z0-9.:-]+(?:/[A-Za-z0-9._/-]*)?", value):
        raise ValueError("invalid site base URL")
    return value


def escape(value):
    return html.escape(str(value), quote=True)


def empty_state():
    return {"schema_version": "1.0", "updated_at_utc": None, "processed_dates": [],
            "ips": {}, "hashes": {}, "hassh": {}, "enrichment_cache": {}, "days": {}}


def read_state(path):
    if not path.exists():
        return empty_state()
    state = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(state, dict) or state.get("schema_version") != "1.0"
            or not isinstance(state.get("processed_dates"), list)
            or any(not isinstance(state.get(field), dict)
                   for field in ("days", "ips", "hashes", "hassh", "enrichment_cache"))):
        raise ValueError("unsupported IOC state format")
    return state


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
        try:
            json.dump(value, handle, indent=2, sort_keys=True, ensure_ascii=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def stream_for(filename, target):
    if match := BATCH.fullmatch(filename):
        stamps = {value.strftime("%Y%m%d") for value in (target, target + timedelta(days=1))}
        return match[1] if match[2] in stamps else None
    return next((prefix for prefix in SERVICES if
                 filename.startswith(f"{prefix}-{target}") and
                 filename.endswith((".jsonl", ".jsonl.gz"))), None)
