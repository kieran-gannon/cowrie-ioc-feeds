import csv
import hashlib
import ipaddress
import json

from conftest import TARGET
from scripts.common import empty_state
from scripts.export_feeds import export, validate
from scripts.extract_iocs import extract
from scripts.render_site import render


def test_output_integrity(sample, tmp_path):
    _, state = sample
    state["sensor_region"] = '<script>alert("fixture")</script>'
    manifest = export(state, TARGET, tmp_path / "feeds")
    page = tmp_path / "index.html"
    render(manifest, page)
    validate(tmp_path)
    html = page.read_text()
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert len(manifest["feeds"]) == 11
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
