import gzip

from conftest import TARGET, emit
from scripts.common import empty_state
from scripts.extract_iocs import extract
from scripts.export_feeds import export


def test_hygiene(tmp_path):
    def command(ip, session="", text="nvidia-smi", timestamp=f"{TARGET}T23:59:59.999999Z"):
        return dict(src_ip=ip, session=session, input=text, timestamp=timestamp,
                    eventid="cowrie.command.input")

    rows = [command(ip) for ip in ("127.0.0.1", "::1", "31.57.224.221", "10.0.0.5",
                                  "192.168.1.10", "100.64.0.1", "224.0.0.1", "invalid")]
    rows += [command("45.142.212.19", timestamp="2026-11-29T00:00:00Z"),
             command("45.142.212.20", "validation"), command("162.142.125.5"),
             command("45.142.212.21")]
    emit(tmp_path, "cowrie-hybrid", TARGET, rows)
    emit(tmp_path, "cowrie-hybrid", TARGET, [
        command("45.142.212.20", "validation", "touch /tmp/DASHBOARD_VALIDATION_20261128.bin"),
    ], "-second")
    state = empty_state()
    extract(TARGET, tmp_path, state)
    assert list(state["ips"]) == ["45.142.212.21"]
    assert state["days"][str(TARGET)]["hygiene"] == {
        "raw_events": 13, "excluded_noise": 11, "excluded_benign_scanners": 1, "parse_errors": 0
    }
    export(state, TARGET, tmp_path / "feeds")
    for feed in (tmp_path / "feeds").iterdir():
        assert "162.142.125.5" not in feed.read_text()


def test_bad_gzip_and_partial_jsonl(tmp_path, capsys):
    path = tmp_path / f"ollama-decoy-{TARGET}.jsonl.gz"
    path.write_bytes(b"invalid gzip")
    other = tmp_path / f"ollama-decoy-{TARGET}-other.jsonl.gz"
    with gzip.open(other, "wb") as handle:
        handle.write(b'\n{invalid}\n[]\n{"timestamp":"2026-11-28T00:00:00Z","src_ip":"45.142.212.20","rate_limited":true}\n')
    state = empty_state()
    extract(TARGET, tmp_path, state)
    assert state["ips"]["45.142.212.20"]["high_confidence"]
    assert state["days"][str(TARGET)]["hygiene"]["parse_errors"] == 3
    assert "warning: no docker-decoy logs" in capsys.readouterr().err
