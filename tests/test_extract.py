import json

from conftest import TARGET, emit
from scripts.common import defang, empty_state
from scripts.export_feeds import export
from scripts.extract_iocs import extract


def test_classification(sample, tmp_path):
    _, state = sample
    export(state, TARGET, tmp_path)
    blocklist = (tmp_path / "high-confidence-ips-24h.txt").read_text().splitlines()
    assert sorted(line for line in blocklist if not line.startswith("#")) == [
        "194.180.49.82", "2606:4700::1111", "45.142.212.21"]
    for feed, technique in (("gpu-miner-iocs", "T1082"), ("ollama-abusers-7d", "T1595"),
                            ("docker-escapes-7d", "T1611"), ("hassh-7d", "T1110")):
        payload = json.loads((tmp_path / f"{feed}.json").read_text())
        assert payload["count"] == 1
        assert technique in payload["items"][0]["mitre"]
    assert set(state["hashes"]) == {"a" * 64, "b" * 64}
    assert state["hashes"]["a" * 64]["defanged_urls"] == ["hxxp://194.180.49[.]82/path.sh"]


def test_defang():
    assert defang("HTTP://194.180.49.82/x.sh") == "hxxp://194.180.49[.]82/x.sh"
    assert defang("https://example.com:8443/a.b?x=c.d") == "hxxps://example[.]com:8443/a.b?x=c.d"
    assert defang("ftp://user:pass@example.com/a") == "fxp://example[.]com/a"


def test_auth_requires_prior_login_in_same_session(tmp_path):
    rows = []
    for address, events in {
        "45.142.212.19": [("login.success", "a"), ("command.input", "a")],
        "45.142.212.20": [("command.input", "b"), ("login.success", "b")],
        "45.142.212.21": [("login.success", "c"), ("command.input", "d")],
        "45.142.212.22": [("login.success", "e"), ("command.hybrid", "e")],
    }.items():
        for index, (eventid, session) in enumerate(events):
            rows.append(dict(src_ip=address, eventid=f"cowrie.{eventid}", session=session,
                             timestamp=f"{TARGET}T00:00:0{index}Z", provenance="llm_simulated"))
    emit(tmp_path, "cowrie-hybrid", TARGET, rows)
    state = empty_state()
    extract(TARGET, tmp_path, state)
    assert [ip for ip, row in state["ips"].items() if row["high_confidence"]] == ["45.142.212.19"]


def test_native_docker_deployment_fields_and_validation_flag(tmp_path):
    emit(tmp_path, "docker-decoy", TARGET, [
        {"timestamp": f"{TARGET}T01:00:00Z", "src_ip": "45.142.212.20",
         "deployment": {"Binds": ["/:/host:rw"]}},
        {"timestamp": f"{TARGET}T01:01:00Z", "src_ip": "45.142.212.21",
         "deployment": {"Privileged": True}},
        {"timestamp": f"{TARGET}T01:02:00Z", "src_ip": "45.142.212.22",
         "method": "POST", "path": "/v1.41/containers/create", "validation": True},
    ])
    state = empty_state()
    extract(TARGET, tmp_path, state)
    assert set(state["ips"]) == {"45.142.212.20", "45.142.212.21"}
    assert all(row["high_confidence"] for row in state["ips"].values())
