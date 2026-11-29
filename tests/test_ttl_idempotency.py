from datetime import timedelta

from conftest import TARGET, emit
from scripts.common import empty_state
from scripts.extract_iocs import extract, window_rows


def test_idempotent_and_force_replaces(sample):
    logs, state = sample
    original = state["ips"]["194.180.49.82"]["hit_count"]
    assert not extract(TARGET, logs, state)
    assert state["ips"]["194.180.49.82"]["hit_count"] == original
    assert extract(TARGET, logs, state, force=True)
    assert state["ips"]["194.180.49.82"]["hit_count"] == original
    assert state["hashes"]["a" * 64]["hit_count"] == 1


def test_windows_do_not_promote_later_passive_hits(tmp_path):
    state = empty_state()
    for index, elapsed in enumerate((30, 29, 7, 6, 1, 0), 1):
        target = TARGET - timedelta(days=elapsed)
        address = f"45.142.212.{index}"
        when = f"{target}T23:59:59.999999Z"
        emit(tmp_path, "cowrie-hybrid", target, [
            dict(src_ip=address, timestamp=when, eventid="cowrie.session.file_upload", shasum="c" * 64),
            dict(src_ip=address, timestamp=when, eventid="cowrie.client.kex", hassh=f"{index:032x}"),
            dict(src_ip="45.142.212.1", timestamp=when, eventid="cowrie.login.failed"),
        ])
        extract(target, tmp_path, state)
    eligible = lambda row: row["high_confidence"]
    assert set(window_rows(state, TARGET, "ips", 1, eligible)) == {"45.142.212.6"}
    assert set(window_rows(state, TARGET, "ips", 7, eligible)) == {
        f"45.142.212.{index}" for index in (4, 5, 6)
    }
    assert "45.142.212.1" not in window_rows(state, TARGET, "ips", 30, eligible)
    assert set(state["hassh"]) == {f"{index:032x}" for index in (4, 5, 6)}
    assert state["hashes"]["c" * 64]["hit_count"] == 6


def test_ip_sessions_across_days_and_decoy_requests(tmp_path):
    address = "45.142.212.50"
    prior = TARGET - timedelta(days=1)

    def event(target, **fields):
        return dict(timestamp=f"{target}T01:00:00Z", src_ip=address, **fields)

    emit(tmp_path, "cowrie-hybrid", prior, [
        event(prior, session="same", eventid="cowrie.session.connect"),
        event(prior, session="same", eventid="cowrie.command.input"),
        event(prior, eventid="cowrie.command.input"),
    ])
    emit(tmp_path, "cowrie-hybrid", TARGET, [
        event(TARGET, session="same", eventid="cowrie.command.input"),
        event(TARGET, session="new", eventid="cowrie.session.connect"),
    ])
    for stream in ("ollama-decoy", "docker-decoy"):
        emit(tmp_path, stream, TARGET, [event(TARGET), event(TARGET)])
    state = empty_state()
    extract(prior, tmp_path, state)
    extract(TARGET, tmp_path, state)
    assert state["days"][str(prior)]["ips"][address]["session_count"] == 1
    assert state["days"][str(TARGET)]["ips"][address]["session_count"] == 6
    for force in (False, True):
        extract(TARGET, tmp_path, state, force=force)
        row = window_rows(state, TARGET, "ips", 7)[address]
        assert (row["hit_count"], row["session_count"]) == (9, 6)
        assert "session_ids" not in row

    legacy = state["days"][str(prior)]["ips"][address]
    for key in ("session_count", "session_ids", "sessionless_requests"):
        del legacy[key]
    assert window_rows(state, TARGET, "ips", 7)[address]["session_count"] is None
