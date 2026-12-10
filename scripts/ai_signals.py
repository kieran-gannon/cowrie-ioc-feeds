"""Passive qualification for AI feeds. Publish only fixed labels and IOC fields."""
import json
from urllib.parse import unquote

IP_FEEDS = (
    "llmjacking-active-ips", "agentjacking-openclaw-ips", "ray-rce-ips",
    "ai-infra-scanners", "canary-triggers-ips",
)
NEW_STREAMS = ("ray-decoy", "openclaw-ny", "canary-triggers-sg")
INFERENCE = {"/api/generate", "/api/chat", "/v1/chat/completions", "/v1/responses", "/v1/completions"}
PAYLOAD_SURFACES = {
    "ray": "ray-decoy", "openclaw": "openclaw-ny", "galah": "galah-ny",
    "docker": "docker-decoy", "docker-cmd": "docker-decoy",
    "redis": "redis-decoy", "redis-inline": "redis-decoy",
}
WEBUI_CUTOVER = "2026-12-10T17:47:55Z"
NY_SURFACES = {"openclaw-ny", "galah-ny"}


def sensor(surface):
    return "new-york" if surface in NY_SURFACES else "singapore"


def payload_surface(source_type, hint):
    if source_type == "dropper_stage2":
        return hint if isinstance(hint, str) and hint in PAYLOAD_SURFACES.values() else None
    return PAYLOAD_SURFACES.get(source_type)


def rpc_frame(body):
    if not isinstance(body, str):
        return False
    try:
        frame = json.loads(body)
    except (ValueError, RecursionError):
        return False
    return isinstance(frame, dict) and isinstance(frame.get("method"), str) and bool(frame["method"].strip())


def request_signals(stream, event):
    method = event.get("method")
    path = event.get("path")
    path = (path.partition("?")[0].rstrip("/") or "/") if isinstance(path, str) and path else ""
    tags = set()
    surface = stream
    if stream == "ollama-decoy" and event.get("eventid") == "ollama.http.request":
        if not isinstance(method, str) or not method or not path:
            return surface, tags
        surface = "openai-compatible" if event.get("dst_port") == 8000 else stream
        tags.add("ai-infra-scanners")
        if method == "POST" and path in INFERENCE:
            tags.add("llmjacking-active-ips")
    elif stream in {"web-decoy", "web-decoy-app", "galah-ny"} and path and method:
        if stream == "galah-ny":
            if event.get("listener_port") not in ("18080", 18080, "18443", 18443, "3000", 3000):
                return surface, tags
            if method == "POST" and path.startswith("/api/v1/auths/"):
                tags.add("agentjacking-openclaw-ips")
        if stream != "web-decoy-app":
            tags.add("ai-infra-scanners")
        if method == "POST" and path in INFERENCE:
            tags.add("llmjacking-active-ips")
    elif stream == "ray-decoy" and path and method:
        tags.add("ai-infra-scanners")
        entrypoint = event.get("entrypoint")
        if method == "POST" and path == "/api/jobs" and isinstance(entrypoint, str) and entrypoint.strip():
            tags.add("ray-rce-ips")
    elif stream == "openclaw-ny":
        kind = event.get("event")
        if kind in ("http", "websocket_handshake", "websocket_frame"):
            tags.add("ai-infra-scanners")
        request = event.get("request")
        query = {unquote(part.partition("=")[0]) for part in request.partition("?")[2].split("&")} if isinstance(request, str) else set()
        if ((kind == "websocket_frame" and rpc_frame(event.get("body")))
                or (kind == "http" and method == "POST" and path == "/tools/invoke")
                or (kind in ("http", "websocket_handshake") and query & {"token", "gatewayUrl"})):
            tags.add("agentjacking-openclaw-ips")
        if kind == "http" and method == "POST" and path in INFERENCE:
            tags.add("llmjacking-active-ips")
    elif stream == "canary-triggers-sg" and event.get("event") == "canary.trigger":
        tags.add("canary-triggers-ips")
    return surface, tags
