import csv
import hashlib
import ipaddress
import json
from datetime import UTC, datetime

from conftest import TARGET
from scripts.ai_signals import IP_FEEDS
from scripts.common import empty_state
from scripts.export_feeds import export, validate
from scripts.extract_iocs import extract
from scripts.render_site import render


def test_output_integrity(sample, tmp_path):
    _, state = sample
    state["sensor_region"] = '<script>alert("fixture")</script>'
    built_at = datetime(2026, 12, 5, 11, 5, 44, 270470, tzinfo=UTC)
    manifest = export(state, TARGET, tmp_path / "feeds", now=built_at)
    page = tmp_path / "index.html"
    render(manifest, page)
    validate(tmp_path)
    html = page.read_text()
    assert html.count("<script>") == 1
    assert '<script>alert("fixture")</script>' not in html
    timestamp = manifest["generated_at_utc"]
    assert timestamp.endswith("Z") and datetime.fromisoformat(timestamp) == built_at
    assert (
        f'Last rebuilt <time id="last-rebuilt" datetime="{timestamp}" title="{timestamp}">'
        '2026-12-05 11:05:44 UTC</time>'
    ) in html
    assert f'Data through <time datetime="{TARGET}">{TARGET}</time> (00:00–23:59 UTC)' in html
    assert "Daily feeds cover 00:00–23:59 UTC of the previous UTC day." in html
    for scheduled in ("00:15", "02:30"):
        assert f'<span data-utc-time="{scheduled}">{scheduled} UTC</span>' in html
    assert "&lt;script&gt;" in html
    assert len(manifest["feeds"]) == 13 + 2 * (len(IP_FEEDS) + 2)
    for item in manifest["feeds"]:
        path = tmp_path / item["path"]
        data = path.read_bytes()
        assert item["bytes"] == len(data)
        assert item["sha256"] == hashlib.sha256(data).hexdigest()
        assert f'href="{item["path"]}"' in html
        if item["format"] == "txt":
            addresses = [line for line in data.decode().splitlines() if not line.startswith("#")]
            assert addresses == sorted(set(addresses))
            assert all(str(ipaddress.ip_address(address)) == address for address in addresses)
            assert len(addresses) == item["count"]
        elif item["format"] == "csv":
            with path.open(newline="") as handle:
                assert len(list(csv.DictReader(handle))) == item["count"]
        else:
            payload = json.loads(data)
            assert len(payload["items"]) == payload["count"] == item["count"]


def test_empty_first_run(tmp_path):
    state = empty_state()
    extract(TARGET, tmp_path, state)
    manifest = export(state, TARGET, tmp_path / "feeds")
    assert all(item["count"] == 0 for item in manifest["feeds"])


def test_structured_ip_feeds_include_sessions(sample, tmp_path):
    _, state = sample
    export(state, TARGET, tmp_path)
    for feed, hits in (("gpu-miner-iocs", 5), ("ollama-abusers-7d", 1), ("docker-escapes-7d", 1)):
        item, = json.loads((tmp_path / f"{feed}.json").read_text())["items"]
        assert (item["hit_count"], item["session_count"]) == (hits, 1)
        assert "session_ids" not in item
        with (tmp_path / f"{feed}.csv").open(newline="") as handle:
            row, = csv.DictReader(handle)
        assert (row["hit_count"], row["session_count"]) == (str(hits), "1")
