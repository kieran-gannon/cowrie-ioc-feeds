import gzip
import json
from datetime import date

from scripts.common import empty_state
from scripts.export_feeds import export, validate
from scripts.extract_iocs import extract
from scripts.render_site import render


def test_ai_feeds_use_only_qualified_evidence(tmp_path):
    target = date(2026, 12, 11)
    stamp = f"{target}T12:00:00Z"
    digest = "a" * 64

    def archive(stream, rows):
        name = f"{stream}-20261212T001500Z-s00000000000000000001-o000000000000-aaaaaaaaaaaaaaaa.jsonl.gz"
        with gzip.open(tmp_path / name, "wt") as handle:
            for row in rows:
                handle.write(json.dumps({"timestamp": stamp, "src_ip": "8.8.4.4", **row}) + "\n")

    archive("ollama-decoy", [
        {"eventid": "ollama.http.request", "method": "GET", "path": "/v1/models", "dst_port": 8000},
        {"eventid": "ollama.http.request", "method": "POST", "path": "/v1/chat/completions", "src_ip": "8.8.8.8"},
    ])
    archive("ray-decoy", [
        {"method": "POST", "path": "/api/jobs/", "remote_ip": "1.0.0.1", "entrypoint": "echo fixture"},
        {"method": "POST", "path": "/api/jobs/", "remote_ip": "1.1.1.1"},
    ])
    archive("openclaw-ny", [
        {"event": "websocket_handshake", "method": "GET", "path": "/", "request": "/"},
        {"event": "http", "method": "GET", "path": "/", "request": "/?token=never-export", "src_ip": "9.9.9.9"},
        {"event": "websocket_frame", "path": "/", "body": '{"method":"connect"}', "src_ip": "149.112.112.112"},
        {"event": "http", "method": "POST", "path": "/tools/invoke", "validation": True},
    ])
    archive("galah-ny", [{
        "eventTime": stamp, "srcIP": "208.67.222.222", "port": "18080",
        "httpRequest": {"request": "/api/v1/auths/signin", "method": "POST"},
    }])
    archive("canary-triggers-sg", [
        {"event": "canary.trigger", "src_ip": "4.2.2.1"},
        {"event": "canary.trigger", "src_ip": "31.57.224.221"},
    ])
    archive("fetched-payloads-sg", [
        {"source_type": "ray", "sha256": digest, "defanged_url": "hxxp://8.8.8[.]8/p.sh?token=never-export"},
        {"source_type": "ray", "error": "TimeoutError", "defanged_url": "hxxp://9.9.9[.]9/fail"},
        {"source_type": "redis-inline", "eventid": "cowrie.payload.capture", "capture_status": "complete",
         "size_bytes": 100, "sha256": "b" * 64},
    ])
    state = empty_state()
    extract(target, tmp_path, state)
    state["enrichment_cache"][digest] = {"status": "found", "reference_url": f"https://bazaar.abuse.ch/sample/{digest}/"}
    manifest = export(state, target, tmp_path / "feeds")
    render(manifest, tmp_path / "index.html")
    validate(tmp_path)

    def plain(feed):
        return set((tmp_path / "feeds" / f"{feed}.txt").read_text().splitlines())

    assert plain("llmjacking-active-ips") == {"8.8.8.8"}
    assert plain("agentjacking-openclaw-ips") == {"9.9.9.9", "149.112.112.112", "208.67.222.222"}
    assert plain("ray-rce-ips") == {"1.0.0.1"}
    assert {"8.8.4.4", "1.1.1.1"} <= plain("ai-infra-scanners")
    assert plain("canary-triggers-ips") == {"4.2.2.1"}
    assert plain("ai-payload-urls") == {"hxxp://8.8.8[.]8/p.sh"}
    assert plain("ai-sha256") == {digest, "b" * 64}
    hashes = json.loads((tmp_path / "feeds/ai-sha256.json").read_text())["items"]
    assert hashes[0]["mb_status"] == "found"
    assert hashes[0]["surfaces"] == ["ray-decoy"]
    assert all("never-export" not in path.read_text() for path in (tmp_path / "feeds").iterdir())
