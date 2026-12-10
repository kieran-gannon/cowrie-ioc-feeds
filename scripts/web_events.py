"""Normalize HTTP decoy request records and inspect passive command evidence."""
import json
import re
from datetime import UTC, datetime
from urllib.parse import unquote_plus

from .common import timestamp
from .payload_delivery import command_delivery_urls, command_segments

GO_UTC = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?) \+0000 UTC(?: m=[+-][\d.]+)?")
ROUTINE_HEADERS = {"host", "referer", "origin", "user-agent", "accept", "cookie"}
SECRET_HEADERS = {"authorization", "proxy-authorization"}
SUBSHELL = re.compile(r"""'[^']*'|\\.|(?P<start>\$\(|`)""")


def mapping(value):
    return value if isinstance(value, dict) else {}


def string(value):
    return value if isinstance(value, str) else ""


def header_values(value):
    return [string(item) for item in value] if isinstance(value, list) else [string(value)]


def normalize_web_event(stream, event):
    if stream == "galah-ny":
        request = mapping(event.get("httpRequest"))
        raw_time = string(event.get("eventTime"))
        match = GO_UTC.fullmatch(raw_time)
        when = timestamp(f"{match[1]}+00:00" if match else raw_time)
        address, path = event.get("srcIP"), request.get("request")
        body, agent = request.get("body"), request.get("userAgent")
    elif stream == "web-decoy":
        request = mapping(event.get("request"))
        when = datetime.fromtimestamp(event["ts"], UTC)
        address, path = request.get("remote_ip"), request.get("uri")
        body, agent = "", ""
    else:
        request = event
        when = timestamp(event.get("timestamp"))
        address, path = event.get("remote_ip"), event.get("path")
        body, agent = event.get("body"), event.get("user_agent")

    headers = {key.lower(): header_values(value)
               for key, value in mapping(request.get("headers")).items()}
    if agent:
        headers.setdefault("user-agent", []).append(string(agent))
    return {
        "timestamp": when.isoformat(), "src_ip": address, "path": string(path),
        "method": string(request.get("method")).upper(), "body": string(body),
        "headers": headers, "listener_port": event.get("port"), "validation": event.get("validation"),
    }


def decoded(value):
    for _ in range(2):
        next_value = unquote_plus(value)
        if next_value == value:
            break
        value = next_value
    return value


def body_strings(body):
    try:
        value = json.loads(body)
    except (ValueError, RecursionError):
        yield body
        if "=" in body:
            yield from parameter_values(body)
        return
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, str):
            yield item


def parameter_values(query):
    for parameter in query.split("&"):
        key, separator, value = parameter.partition("=")
        yield value if separator else key


def command_candidates(value, *, require_separator=False):
    value = decoded(value)
    if require_separator:
        segments = command_segments(value)
        next(segments, None)
        yield from segments
    else:
        yield value
    start = None
    for token in SUBSHELL.finditer(value):
        if token["start"]:
            if start is not None:
                yield value[start:token.start()]
            start = token.end()
    if start is not None:
        yield value[start:]


def web_delivery_urls(event, *, excluded_ips):
    if event["method"] == "CONNECT":
        return
    path, _, query = event["path"].partition("?")
    values = [path, *parameter_values(query)]
    inference = path.rstrip("/") in {"/v1/chat/completions", "/api/chat", "/api/generate"}
    if event["method"] == "POST" and event["body"] and not inference:
        values.extend(body_strings(event["body"]))
    for value in values:
        for candidate in command_candidates(value):
            yield from command_delivery_urls(candidate, public_only=True, excluded_ips=excluded_ips)
    for header, values in event["headers"].items():
        if header in SECRET_HEADERS:
            continue
        for value in values:
            for candidate in command_candidates(value, require_separator=header in ROUTINE_HEADERS):
                yield from command_delivery_urls(candidate, public_only=True, excluded_ips=excluded_ips)
