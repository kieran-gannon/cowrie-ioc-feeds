import csv
import gzip
import json
from unittest.mock import Mock

from conftest import TARGET
from scripts.common import empty_state, read_state, write_json
from scripts.enrich_hashes import enrich
from scripts.export_feeds import export
from scripts.extract_iocs import extract
from test_fetch_drive import batch

NY = "fetched-payloads-cowrie-ny-sensor-01"
SG = "fetched-payloads-cowrie-hybrid"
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
