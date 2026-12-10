import csv
import gzip
import hashlib
import json
from datetime import timedelta
from unittest.mock import Mock

from conftest import TARGET
from scripts.common import empty_state, read_state, write_json
from scripts.enrich_hashes import enrich
from scripts.export_feeds import export, validate
from scripts.extract_iocs import extract
from scripts.render_site import render
from test_fetch_drive import batch, drive

NY = "fetched-payloads-ny"
SG = "fetched-payloads-sg"
OBSERVED = f"{TARGET}T03:14:00Z"
DIGEST = "a" * 64
PARENT = "b" * 64


def receipt(**fields):
    return {
        "eventid": "cowrie.payload.fetch",
        "timestamp": OBSERVED,
        "sha256": DIGEST,
        "src_ip": "8.8.8.8",
        "defanged_url": "hxxp://9[.]9[.]9[.]9/sample.sh?private=value",
        "source_type": "cowrie",
        **fields,
    }


def save(directory, stream, rows, *, suffix="a"):
    name = batch(stream, TARGET).replace("a" * 16, suffix * 16)
    with gzip.open(directory / name, "wt", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row) + "\n")


def test_receipt_metadata_merges_and_exports(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    cowrie = receipt(session="sg-session")
    galah = receipt(source_type="galah", src_ip="1.1.1.1")
    stage2 = receipt(source_type="dropper_stage2", parent_sha256=PARENT, sensor="galah-ny")
    save(logs, SG, [cowrie])
    save(logs, NY, [galah, stage2])
    save(logs, NY, [galah], suffix="b")
    state = empty_state()
    assert extract(TARGET, logs, state)
    path = tmp_path / "ioc_state.json"
    write_json(path, state)
    state = read_state(path)
    row = state["hashes"][DIGEST]
    assert row == {
        "first_seen_utc": OBSERVED, "last_seen_utc": OBSERVED, "hit_count": 3,
        "defanged_urls": ["hxxp://9.9.9[.]9/sample.sh"],
        "source_ips": ["1.1.1.1", "8.8.8.8"],
        "source_types": ["cowrie", "dropper_stage2", "galah"],
        "parent_sha256": [PARENT], "mitre": ["T1059.004", "T1105", "T1190"],
    }
    assert state["ips"]["1.1.1.1"]["services"] == ["galah-ny"]
    response = Mock(status_code=200)
    response.json.return_value = {"query_status": "hash_not_found"}
    post = Mock(return_value=response)
    enrich(state, post=post, sleep=lambda _: None)
    assert post.call_args.kwargs["data"] == {"query": "get_info", "hash": DIGEST}
    assert state["enrichment_cache"][DIGEST]["status"] == "not_found"
    state["days"][str(TARGET)]["hashes"][PARENT] = {
        "first_seen_utc": OBSERVED, "last_seen_utc": OBSERVED, "hit_count": 1,
        "defanged_urls": [], "source_ips": [], "mitre": [],
    }
    out = tmp_path / "out"
    manifest = export(state, TARGET, out)
    hashes = json.loads((out / "malware-hashes.json").read_text())["items"]
    assert hashes[0]["parent_sha256"] == [PARENT]
    assert hashes[1]["source_types"] == hashes[1]["parent_sha256"] == []
    with (out / "malware-hashes.csv").open() as handle:
        exported = list(csv.DictReader(handle))
    assert exported[0]["source_types"] == "cowrie;dropper_stage2;galah"
    assert exported[0]["parent_sha256"] == PARENT
    delivery = json.loads((out / "payload-delivery-7d.json").read_text())["items"]
    assert len(delivery) == 1
    assert delivery[0]["sha256"] == [DIGEST]
    assert delivery[0]["outcomes"] == ["captured"]
    assert delivery[0]["services"] == ["cowrie-ssh", "galah-ny"]
    assert next(item for item in manifest["feeds"] if item["name"] == "malware-hashes.csv")["count"] == 2
    assert "private=value" not in (out / "malware-hashes.json").read_text()


def test_openclaw_receipt_uses_existing_nyc_archive_and_retains_provenance(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    captured = receipt(source_type="openclaw", sensor="openclaw-ny", parent_sha256=PARENT)
    save(logs, NY, [captured, captured, {**captured, "sha256": PARENT, "validation": True}])
    state = empty_state()
    assert extract(TARGET, logs, state)
    assert set(state["hashes"]) == {DIGEST}
    assert state["hashes"][DIGEST]["hit_count"] == 1
    assert state["ips"]["8.8.8.8"]["services"] == ["openclaw-ny"]
    out = tmp_path / "out"
    export(state, TARGET, out)
    hashes = json.loads((out / "malware-hashes.json").read_text())["items"]
    assert hashes[0]["source_types"] == ["openclaw"]
    assert hashes[0]["parent_sha256"] == [PARENT]
    delivery = json.loads((out / "payload-delivery-7d.json").read_text())["items"]
    assert delivery[0]["services"] == ["openclaw-ny"]
    assert delivery[0]["sha256"] == [DIGEST]


def test_receipt_hygiene_and_missing_optional_fields(tmp_path):
    rows = [
        receipt(sha256=None, error="TimeoutError"),
        receipt(sha256=PARENT, error="TimeoutError"),
        receipt(sha256=PARENT, defanged_url="hxxp://9[.]9[.]9[.]9/%44ASHBOARD_VALIDATION_x.bin"),
        receipt(sha256=PARENT, validation=True),
        receipt(sha256=PARENT, session="407a20c08b7b"),
        *(receipt(sha256=PARENT, src_ip=address) for address in
          ("127.0.0.1", "10.1.0.1", "::ffff:45.45.219.202", "31.57.224.221", "45.45.219.202")),
        {"sha256": DIGEST, "src_ip": "8.8.8.8", "timestamp": OBSERVED},
    ]
    save(tmp_path, NY, rows)
    state = empty_state()
    extract(TARGET, tmp_path, state)
    assert set(state["hashes"]) == {DIGEST}
    assert state["hashes"][DIGEST]["hit_count"] == 1
    assert state["hashes"][DIGEST]["defanged_urls"] == []
    assert set(state["ips"]) == {"8.8.8.8"}
    assert state["days"][str(TARGET)]["hygiene"]["excluded_noise"] == len(rows) - 1


def test_redis_inline_receipt_from_drive_to_site(tmp_path):
    target = TARGET
    name = batch(SG, target + timedelta(days=1))
    captured = receipt(
        eventid="cowrie.payload.capture", source_type="redis-inline",
        capture_status="complete", size_bytes=128, defanged_url=None,
        sensor="redis-decoy-sg", session_id="deadbeef0123456789",
    )
    rejected = [
        {**captured, "sha256": PARENT, "capture_status": "incomplete"},
        {**captured, "sha256": PARENT, "src_ip": "127.0.0.1"},
        {**captured, "sha256": PARENT, "size_bytes": 1024 * 1024 + 1},
    ]
    remote = drive()
    remote.list = Mock(side_effect=[[], [{"id": "inline", "name": name}]])
    payload = gzip.compress("".join(json.dumps(row) + "\n" for row in [captured, *rejected]).encode())

    def download(file_id, path):
        assert file_id == "inline"
        assert path.name == f"{SG}-{target}-{name}"
        path.parent.mkdir(parents=True)
        path.write_bytes(payload)

    remote.download = Mock(side_effect=download)
    logs = tmp_path / "logs"
    state_path = tmp_path / "ioc_state.json"
    remote.fetch(target, logs, state_path)
    remote.download.assert_called_once()
    state = read_state(state_path)
    assert extract(target, logs, state)
    write_json(state_path, state)
    state = read_state(state_path)
    assert set(state["hashes"]) == {DIGEST}
    assert state["hashes"][DIGEST]["source_types"] == ["redis-inline"]
    assert state["ips"]["8.8.8.8"]["services"] == ["redis-decoy"]
    assert state["ips"]["8.8.8.8"]["high_confidence"]

    dist = tmp_path / "dist"
    feeds = dist / "feeds"
    manifest = export(state, target, feeds)
    render(manifest, dist / "index.html")
    validate(dist)
    assert json.loads((feeds / "manifest.json").read_text()) == manifest
    row, = json.loads((feeds / "malware-hashes.json").read_text())["items"]
    assert (row["sha256"], row["source_types"]) == (DIGEST, ["redis-inline"])
    with (feeds / "malware-hashes.csv").open(newline="") as stream:
        row, = csv.DictReader(stream)
    assert (row["sha256"], row["source_types"]) == (DIGEST, "redis-inline")

    feed_names = {item["name"] for item in manifest["feeds"]}
    baseline_dir = tmp_path / "baseline"
    baseline = export(empty_state(), target, baseline_dir)
    assert feed_names == {item["name"] for item in baseline["feeds"]}
    for item in manifest["feeds"]:
        path = feeds / item["name"]
        assert item["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        if item["format"] == "txt":
            entries = lambda file: [line for line in file.read_text().splitlines() if not line.startswith("#")]
            expected = ["8.8.8.8"] if item["name"].startswith("high-confidence-ips-") else []
            if item["name"] == "ai-sha256.txt":
                expected = [DIGEST]
            assert entries(path) == entries(baseline_dir / item["name"]) + expected

    html = (dist / "index.html").read_text()
    methodology = html.split('<section id="methodology">', 1)[1].split("</section>", 1)[0]
    assert "NVIDIA A100 80 GB" in methodology
    assert "Ray Dashboard decoy" in methodology
    assert "Kimi K3.1 Pro via an Ollama Cloud tag" in methodology
    assert "Singapore Redis inline captures" in methodology
    assert "<code>source_types</code>" in methodology
    assert html.count('<tr><th scope="row">') == len(manifest["feeds"])
    assert "redis-abusers-7d" not in html


def test_redis_inline_validation_artifact_without_flag(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    base = receipt(eventid="cowrie.payload.capture", source_type="redis-inline",
                   capture_status="complete", size_bytes=64, defanged_url=None)
    save(logs, SG, [{**base, "filename": "DASHBOARD_VALIDATION_fixture.bin"}])
    state = empty_state()
    assert extract(TARGET, logs, state)
    assert state["hashes"] == {}
    assert state["ips"] == {}
