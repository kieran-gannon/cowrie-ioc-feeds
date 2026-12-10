"""Apply hygiene, classify events and maintain rolling IOC state."""
import argparse
import gzip
import zlib
import json
import re
import shlex
import sys
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatchcase
from ipaddress import ip_network
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

from .ai_signals import IP_FEEDS, NEW_STREAMS, WEBUI_CUTOVER, payload_surface, request_signals, sensor
from .common import NY_RECEIPTS, NY_SSH, RECEIPT_STREAMS, REDIS_STREAM, ROOT, SERVICES, SSH_STREAMS, WEB_STREAMS, day, ip, read_state, stream_for, timestamp, utc, write_json

from .payload_delivery import command_delivery_urls, delivery_urls, is_shared_hosting
from .redis_events import REDIS_NOISE, RedisSession, redis_arguments, redis_delivery_urls
from .web_events import normalize_web_event, web_delivery_urls

GPU = re.compile(r"\b(nvidia-smi|lspci|nvcc|cuda|xmrig|t-rex|lolminer|torch\.cuda)\b", re.I)
FETCH = re.compile(r"\b(curl|wget|tftp|ftpget|scp)\b", re.I)
TRANSFER = {"cowrie.session.file_download", "cowrie.session.file_upload"}
COMMAND = {"cowrie.command.input", "cowrie.command.hybrid"}
RULES = {
    "gpu-lure": ["T1082", "T1496"],
    "payload-fetch": ["T1105"],
    "ollama-abuse": ["T1496", "T1595"],
    "docker-escape": ["T1610", "T1611"],
    "redis-inline": ["T1105"],
    "redis-cron": ["T1053.003"],
    "redis-sshkey": ["T1098.004"],
    "redis-module": ["T1190"],
    "redis-lua-rce": ["T1190"],
}
HEX64 = re.compile("[0-9a-fA-F]{64}")
HEX32 = re.compile("[0-9a-fA-F]{32}")
TEXT_FIELDS = ("filename", "outfile", "input", "url", "path")
HYGIENE = ROOT / "config/hygiene.yaml"
ALLOWLIST = ROOT / "config/benign_scanners.txt"
RECEIPT_TECHNIQUES = {
    "cowrie": ["T1059.004", "T1105"],
    "galah": ["T1190", "T1105"],
    "openclaw": ["T1059.004", "T1105"],
    "ray": ["T1059.004", "T1105"],
    "docker": ["T1105"],
    "docker-cmd": ["T1105"],
    "redis": ["T1105"],
    "redis-inline": ["T1105"],
    "dropper_stage2": ["T1059.004", "T1105"],
}
RECEIPT_SCHEMES = {"hxxp": "http", "hxxps": "https"}
SENSOR_IPS = frozenset(map(ip, ("31.57.224.221", "45.45.219.202")))


def string(value):
    return value if isinstance(value, str) else ""


def load_policy(config, allowlist):
    settings = yaml.safe_load(config.read_text(encoding="utf-8"))
    scanners = [ip_network(line) for raw in allowlist.read_text(encoding="utf-8").splitlines()
                if (line := raw.partition("#")[0].strip())]
    return settings, scanners


def events(directory, target, stats):
    seen = set()
    for path in sorted(directory.rglob("*")):
        stream = stream_for(path.name, target)
        if not stream or not path.is_file():
            continue
        seen.add(stream)
        opener = gzip.open if path.suffix == ".gz" else open
        recovered = 0
        try:
            with opener(path, "rb") as handle:
                for number, line in enumerate(handle, 1):
                    if not line.strip():
                        continue
                    stats["raw_events"] += 1
                    try:
                        event = json.loads(line)
                        if not isinstance(event, dict):
                            raise ValueError("event is not an object")
                    except (ValueError, RecursionError):
                        stats["parse_errors"] += 1
                        print(f"{stream} {target} line {number}: malformed JSON", file=sys.stderr)
                        continue
                    recovered += 1
                    yield stream, event
        except (OSError, EOFError, zlib.error):
            stats["parse_errors"] += 1
            stats["archive_errors"] = stats.get("archive_errors", 0) + 1
            print(f"{stream} {target}: unreadable archive {path.name} after {recovered} records",
                  file=sys.stderr)
    for stream in sorted(SERVICES.keys() - seen):
        print(f"warning: no {stream} logs for {target}", file=sys.stderr)


def validation_artifact(event, globs):
    for field in TEXT_FIELDS:
        for token in re.findall(r"[^\s/\"'<>|;&?=]+", string(event.get(field))):
            if any(fnmatchcase(token, pattern) for pattern in globs):
                return True
    return False


def receipt_urls(event, excluded_ips):
    value = string(event.get("defanged_url"))
    scheme, separator, rest = value.partition("://")
    if not separator or scheme.lower() not in RECEIPT_SCHEMES:
        return set()
    # Refang only the authority in memory for the same hygiene checks as other URLs.
    authority = re.split(r"[/#?]", rest, maxsplit=1)[0]
    raw = f"{RECEIPT_SCHEMES[scheme.lower()]}://{authority.replace('[.]', '.')}{rest[len(authority):]}"
    if re.search(r"[\s\x00-\x1f\x7f\\]", raw):
        return set()
    try:
        parts = urlsplit(raw)
        if not parts.hostname or parts.username is not None:
            return set()
    except ValueError:
        return set()
    raw = parts._replace(query="", fragment="").geturl()
    return set(delivery_urls(raw, public_only=True, excluded_ips=SENSOR_IPS | set(excluded_ips or ())))


def receipt_is_valid(event, policy):
    fields = [unquote(string(event.get(field))) for field in
              ("url", "final_url", "defanged_url", "filename", "outfile", "path")]
    if any("DASHBOARD_VALIDATION_" in value.upper()
           or validation_artifact({"url": value}, policy["excluded_filename_globs"]) for value in fields):
        return False
    if event.get("source_type") == "redis-inline" or event.get("eventid") == "cowrie.payload.capture":
        return (
            event.get("eventid") == "cowrie.payload.capture"
            and event.get("source_type") == "redis-inline"
            and event.get("capture_status") == "complete" and not event.get("error")
            and type(event.get("size_bytes")) is int and 0 < event["size_bytes"] <= 1024 * 1024
            and bool(HEX64.fullmatch(string(event.get("sha256"))))
        )
    if (event.get("eventid") not in (None, "cowrie.payload.fetch") or event.get("error")
            or not HEX64.fullmatch(string(event.get("sha256")))):
        return False
    return True


def clean_events(directory, target, policy, scanners, stats):
    excluded = {ip(value) for value in policy["excluded_ips"]}
    blocked_sessions = set()
    candidates = []
    for stream, event in events(directory, target, stats):
        try:
            if stream in WEB_STREAMS:
                event = normalize_web_event(stream, event)
            receipt = stream in RECEIPT_STREAMS
            observed = event.get("timestamp")
            if receipt:
                observed = observed or event.get("observed_at_utc") or event.get("fetched_at_utc")
            when = timestamp(observed)
            address = ip(event.get("remote_ip" if stream == "ray-decoy" else "src_ip"))
        except (ValueError, OverflowError, TypeError, KeyError, OSError):
            stats["excluded_noise"] += 1
            continue
        non_global = (not address.is_global or address.is_multicast or address.is_reserved
                      or getattr(address, "is_site_local", False))
        redis_log = stream == REDIS_STREAM
        if (when.date() != target or address in excluded
                or (redis_log and (non_global or address in SENSOR_IPS
                                   or event.get("service") != "redis-decoy"))
                or (policy["drop_non_global_ips"] and non_global)
                or (receipt and (non_global or address in SENSOR_IPS or not receipt_is_valid(event, policy)))):
            stats["excluded_noise"] += 1
            continue
        session = string(event.get("session")) if stream in SSH_STREAMS or receipt else ""
        if redis_log or (receipt and event.get("source_type") == "redis-inline"):
            session = string(event.get("session_id"))
        # Preserve Singapore's historical session IDs in rolling state.
        if session and stream in {NY_SSH, NY_RECEIPTS}:
            session = f"{NY_SSH}:{session}"
        artifact = event.get("validation") is True or (
            stream in SSH_STREAMS and validation_artifact(event, policy["excluded_filename_globs"])
        ) or session in policy.get("excluded_session_ids", ())
        if stream in NEW_STREAMS:
            artifact = artifact or any(
                "DASHBOARD_VALIDATION_" in string(event.get(field)).upper()
                for field in ("request", "path", "body", "entrypoint")
            )
        if redis_log and string(event.get("cmd")).upper() != "AUTH":
            artifact = artifact or any(
                "DASHBOARD_VALIDATION_" in arg.upper()
                or validation_artifact({"input": arg}, policy["excluded_filename_globs"])
                for arg in redis_arguments(event)
            )
        if stream in WEB_STREAMS:
            patterns = policy.get("excluded_web_user_agents", {}).get(stream, ())
            artifact = artifact or any(
                fnmatchcase(agent.lower(), pattern.lower())
                for agent in event["headers"].get("user-agent", ()) for pattern in patterns
            ) or validation_artifact(event, policy["excluded_filename_globs"])
        if artifact and session:
            blocked_sessions.add(session)
        candidates.append((stream, event, when, address, session, artifact))

    for stream, event, when, address, session, artifact in candidates:
        if artifact or session in blocked_sessions:
            stats["excluded_noise"] += 1
        elif any(address in network for network in scanners):
            stats["excluded_benign_scanners"] += 1
        else:
            yield stream, event, when, str(address), session


def signals(stream, event, *, excluded_ips=None):
    event_id = string(event.get("eventid"))
    command = stream in SSH_STREAMS and event_id in COMMAND and not (
        event_id == "cowrie.command.hybrid" and event.get("provenance") == "llm_simulated"
    )
    text = string(event.get("input")) if command else ""
    transfer = (stream in SSH_STREAMS and event_id in TRANSFER
                and event.get("provenance") != "llm_simulated")
    transfer_url = string(event.get("url")) if transfer else ""
    listed_urls = set(command_delivery_urls(text, public_only=True, excluded_ips=excluded_ips)) if FETCH.search(text) else set()
    if transfer_url:
        listed_urls.update(delivery_urls(transfer_url, excluded_ips=excluded_ips))
    tags = set()
    if GPU.search(text):
        tags.add("gpu-lure")
    path = string(event.get("path")).partition("?")[0].lower()
    if stream == "ollama-decoy" and (path in {"/api/generate", "/api/chat"}
                                     or event.get("rate_limited") is True):
        tags.add("ollama-abuse")
    if stream == "docker-decoy":
        deployment = event.get("deployment")
        if not isinstance(deployment, dict):
            deployment = {}
        for field in ("Cmd", "Entrypoint", "Env"):
            value = deployment.get(field)
            parts = [string(part) for part in value] if isinstance(value, list) else [string(value)]
            if field == "Env":
                candidates = [re.sub(r"^[A-Za-z_][A-Za-z_0-9]*=", "", part) for part in parts]
            else:
                candidates = [shlex.join(parts) if isinstance(value, list) else parts[0]]
            for candidate in candidates:
                listed_urls.update(command_delivery_urls(candidate, public_only=True, excluded_ips=excluded_ips))
        bind_lists = (event.get("binds"), deployment.get("Binds"))
        host_bind = any(string(bind).startswith("/:/")
                        for binds in bind_lists if isinstance(binds, list) for bind in binds)
        privileged = event.get("privileged") is True or deployment.get("Privileged") is True
        create = string(event.get("method")).upper() == "POST" and re.fullmatch(
            r"(?:/v[0-9.]+)?/(?:containers|images)/create/?", path
        )
        if create or privileged or host_bind:
            tags.add("docker-escape")
    if stream in WEB_STREAMS:
        listed_urls.update(web_delivery_urls(event, excluded_ips=excluded_ips))
    # Ollama request paths can carry behavioral signals. Prompt text is never inspected.
    if listed_urls or (transfer and not transfer_url):
        tags.add("payload-fetch")
    digest = string(event.get("shasum"))
    incomplete = event.get("capture_complete") is False or event.get("partial") or event.get("truncated")
    sha256 = digest.lower() if transfer and not incomplete and HEX64.fullmatch(digest) else None
    return command, tags, listed_urls, sha256


def merge(table, key, incoming):
    row = table.setdefault(key, {})
    for field, value in incoming.items():
        if field == "first_seen_utc":
            row[field] = min(row.get(field, value), value, key=timestamp)
        elif field == "last_seen_utc":
            row[field] = max(row.get(field, value), value, key=timestamp)
        elif isinstance(value, bool):
            row[field] = row.get(field, False) or value
        elif isinstance(value, int):
            row[field] = row.get(field, 0) + value
        else:
            row[field] = sorted(set(row.get(field, ())) | set(value))


def order_redis_events(clean):
    redis = []
    for item in clean:
        if item[0] == REDIS_STREAM:
            redis.append(item)
        else:
            yield item
    # Drive listing and gzip chunk order need not reflect command order.
    yield from sorted(redis, key=lambda item: item[2])


def classify(clean, *, excluded_ips=None, ai=None):
    ips, hashes, hassh, delivery = {}, {}, {}, {}
    ip_sessions = defaultdict(set)
    auth = {}
    commands = {}
    banners = defaultdict(set)
    fingerprints = {}
    receipts = set()
    redis_sessions = defaultdict(RedisSession)
    redis_excluded = SENSOR_IPS | set(excluded_ips or ())
    for stream, event, when, address, session in order_redis_events(clean):
        seen = utc(when)
        times = {"first_seen_utc": seen, "last_seen_utc": seen}
        if ai is not None and (stream != "galah-ny" or when >= timestamp(WEBUI_CUTOVER)):
            surface, feed_names = request_signals(stream, event)
            for feed in feed_names:
                merge(ai.setdefault(feed, {}), address, {
                    **times, "hit_count": 1, "sensors": [sensor(surface)], "surfaces": [surface],
                })
        if stream in NEW_STREAMS:
            continue
        event_id = event.get("eventid") if stream in SSH_STREAMS else None
        session_key = (address, session)
        redis_log = stream == REDIS_STREAM
        if redis_log:
            cmd = string(event.get("cmd")).upper()
            args = redis_arguments(event)
            if cmd in REDIS_NOISE or (cmd == "CONFIG" and args and args[0].upper() == "GET"):
                continue
        if session and (stream in SSH_STREAMS or redis_log):
            ip_sessions[address].add(session)
        command, tags, listed_urls, sha256 = signals(stream, event, excluded_ips=excluded_ips)
        receipt = stream in RECEIPT_STREAMS
        service = SERVICES[stream]
        if redis_log:
            listed_urls = redis_delivery_urls(cmd, args, redis_excluded)
            # Keep valid standalone downloader URLs without making an IP high confidence.
            tags = (redis_sessions[session_key] if session else RedisSession()).tags(cmd, args, redis_excluded)
        if receipt:
            sha256 = event["sha256"].lower()
            source_type = string(event.get("source_type")) or "cowrie"
            parent = string(event.get("parent_sha256")).lower()
            parent = parent if HEX64.fullmatch(parent) else None
            listed_urls = set() if source_type == "redis-inline" else receipt_urls(event, excluded_ips)
            identity = (stream, sha256, when, address, session, source_type, parent,
                        string(event.get("defanged_url")))
            if identity in receipts:
                continue
            receipts.add(identity)
            if source_type == "redis-inline":
                service = "redis-decoy"
                tags.add("redis-inline")
                if session:
                    ip_sessions[address].add(session)
            else:
                tags.add("payload-fetch")
            if source_type == "galah" or (source_type == "dropper_stage2" and event.get("sensor") == "galah-ny"):
                service = "galah-ny"
            elif stream == NY_RECEIPTS and source_type == "openclaw":
                service = "openclaw-ny"
            if ai is not None and (surface := payload_surface(source_type, event.get("sensor"))):
                if surface == "galah-ny" and when < timestamp(WEBUI_CUTOVER):
                    surface = None
            else:
                surface = None
            if surface:
                metadata = {**times, "sensors": [sensor(surface)], "surfaces": [surface],
                            "source_types": [source_type], "hit_count": 1}
                merge(ai.setdefault("ai-sha256", {}), sha256, metadata)
                for _, url in listed_urls:
                    merge(ai.setdefault("ai-payload-urls", {}), url, {**metadata, "sha256": [sha256]})
        found_urls = {url for _, url in listed_urls}
        mitre = {technique for tag in tags for technique in RULES[tag]}
        if receipt:
            mitre.update(RECEIPT_TECHNIQUES.get(source_type, ()))
        port = 6379 if service == "redis-decoy" else event.get("dst_port")
        merge(ips, address, {
            **times, "hit_count": 1, "high_confidence": bool(tags),
            "sessionless_requests": int(stream not in SSH_STREAMS and not session),
            "services": [service], "tags": tags, "mitre": mitre,
            "ports": [port] if type(port) is int and 0 < port <= 65535 else [],
            "sample_urls_defanged": found_urls, "sample_hashes": [sha256] if sha256 else [],
        })
        status = "captured" if sha256 and (receipt or event_id == "cowrie.session.file_download") else "attempted"
        for host, url in listed_urls:
            merge(delivery, url, {
                **times, "outcomes": [status], "hosts": [host], "services": [service],
                "shared_hosting": is_shared_hosting(host),
                "sha256": [sha256] if status == "captured" else [],
                "sessions": [session] if session else [],
            })
        if sha256:
            metadata = {}
            if receipt:
                metadata = {"source_types": [source_type] if source_type in RECEIPT_TECHNIQUES else [],
                            "parent_sha256": [parent] if parent else []}
            merge(hashes, sha256, {**times, "hit_count": 1, "defanged_urls": found_urls,
                                   "source_ips": [address], **metadata,
                                   "mitre": mitre if receipt else ["T1105", "T1059.004"]})
        if session and event_id == "cowrie.login.success":
            auth[session_key] = min(when, auth.get(session_key, when))
        if session and command:
            commands[session_key] = max(when, commands.get(session_key, when))
        if session and event_id == "cowrie.client.version" and string(event.get("version")):
            banners[session_key].add(string(event["version"])[:160])
        fingerprint = string(event.get("hassh"))
        if event_id == "cowrie.client.kex" and HEX32.fullmatch(fingerprint):
            key = (fingerprint.lower(), session_key if session else (address, when))
            merge(fingerprints, key, times)

    for address, row in ips.items():
        row["session_ids"] = sorted(ip_sessions.get(address, ()))
        row["session_count"] = len(row["session_ids"]) + row["sessionless_requests"]

    for key in auth.keys() & commands.keys():
        if auth[key] <= commands[key]:
            ips[key[0]]["high_confidence"] = True

    for (fingerprint, session_key), times in fingerprints.items():
        merge(hassh, fingerprint, {**times, "session_count": 1,
                                   "client_banners": banners.get(session_key, ()), "mitre": ["T1110"]})
    return ips, hashes, hassh, delivery


def window_rows(state, target, table, days=None, matches=lambda row: True):
    start = target - timedelta(days=days - 1) if days else None
    result = {}
    unknown_sessions = set()
    for key, bucket in sorted(state["days"].items()):
        if key > target.isoformat() or (start and key < start.isoformat()):
            continue
        for indicator, row in bucket.get(table, {}).items():
            if matches(row):
                if table == "ips" and "session_ids" not in row:
                    unknown_sessions.add(indicator)
                merge(result, indicator, row)
    if table == "ips":
        for indicator, row in result.items():
            ids = row.pop("session_ids", ())
            requests = row.pop("sessionless_requests", 0)
            row["session_count"] = None if indicator in unknown_sessions else len(ids) + requests
    return result


def extract(target, log_dir, state, config=HYGIENE, allowlist=ALLOWLIST, force=False, *, strict_archives=False):
    date_key = target.isoformat()
    if date_key in state["days"] and not force:
        return False
    settings, scanners = load_policy(config, allowlist)
    stats = dict.fromkeys(("raw_events", "excluded_noise", "excluded_benign_scanners", "parse_errors"), 0)
    ai = {}
    ips, hashes, hassh, delivery = classify(
        clean_events(log_dir, target, settings, scanners, stats), ai=ai,
        excluded_ips={ip(value) for value in settings["excluded_ips"]},
    )
    if strict_archives and stats.get("archive_errors"):
        raise RuntimeError(f"Unreadable Drive archive for {target}; IOC state was left unchanged")
    state["days"][date_key] = {"ips": ips, "hashes": hashes, "hassh": hassh,
                               "payload_delivery": delivery, "hygiene": stats, **ai}
    state["processed_dates"] = sorted(state["days"])
    latest = day(state["processed_dates"][-1])
    for key, bucket in state["days"].items():
        for table, retention in (("ips", 30), ("hassh", 7), ("payload_delivery", 7),
                                 *((feed, 7) for feed in IP_FEEDS), ("ai-payload-urls", 7)):
            if day(key) < latest - timedelta(days=retention - 1):
                bucket.pop(table, None)
    state["ips"] = window_rows(state, latest, "ips", 30)
    state["hassh"] = window_rows(state, latest, "hassh", 7)
    state["hashes"] = window_rows(state, latest, "hashes")
    state["sensor_region"] = settings["sensor_region"]
    state["updated_at_utc"] = utc(datetime.now(UTC))
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", required=True, type=day)
    parser.add_argument("--log-dir", required=True, type=Path)
    parser.add_argument("--state-path", required=True, type=Path)
    parser.add_argument("--hygiene-config", type=Path, default=HYGIENE)
    parser.add_argument("--allowlist", type=Path, default=ALLOWLIST)
    parser.add_argument("--force-reprocess", action="store_true")
    args = parser.parse_args()
    state = read_state(args.state_path)
    if extract(args.date, args.log_dir, state, args.hygiene_config, args.allowlist, args.force_reprocess):
        write_json(args.state_path, state)


if __name__ == "__main__":
    main()
