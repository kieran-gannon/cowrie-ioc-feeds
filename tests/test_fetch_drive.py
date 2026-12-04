from datetime import timedelta
from pathlib import Path
from unittest.mock import Mock

import pytest

from conftest import TARGET
from scripts.common import empty_state, read_state, write_json
from scripts.fetch_drive import Drive, UPLOAD


def batch(stream, target):
    return f"{stream}-{target:%Y%m%d}T000100Z-s{'0' * 20}-o{'0' * 12}-{'a' * 16}.jsonl.gz"


def drive():
    remote = Drive.__new__(Drive)
    remote.folder = "private-folder"
    remote.request = Mock()
    return remote


def test_first_fetch_and_cross_midnight_batches(tmp_path):
    remote = drive()
    next_day = TARGET + timedelta(days=1)
    cowrie = batch("cowrie-hybrid", TARGET)
    new_york = batch("cowrie-ny-sensor-01", next_day)
    docker = batch("docker-decoy", next_day)
    ollama = f"ollama-decoy-{TARGET}.jsonl.gz"
    remote.list = Mock(side_effect=[[], [
        {"id": "a", "name": cowrie}, {"id": "b", "name": docker},
        {"id": "c", "name": batch("ollama-decoy", next_day + timedelta(days=1))},
        {"id": "d", "name": ollama}, {"id": "e", "name": docker},
        {"id": "f", "name": new_york},
    ]])
    remote.download = Mock()
    path = tmp_path / "state.json"
    remote.fetch(TARGET, tmp_path / "logs", path)
    assert read_state(path) == empty_state()
    assert {call.args[0]: call.args[1].name for call in remote.download.call_args_list} == {
        "a": f"cowrie-hybrid-{TARGET}-{cowrie}", "b": f"docker-decoy-{TARGET}-{docker}", "d": ollama,
        "f": f"cowrie-ny-sensor-01-{TARGET}-{new_york}",
    }
    assert "docker-decoy-20261129T" in remote.list.call_args.args[0]
    assert "cowrie-ny-sensor-01-20261129T" in remote.list.call_args.args[0]


def test_processed_date_does_not_list_logs(tmp_path):
    remote = drive()
    state = empty_state()
    state["processed_dates"] = [str(TARGET)]
    remote.list = Mock(return_value=[{"id": "state"}])
    remote.download = Mock(side_effect=lambda file_id, filename: write_json(Path(filename), state))
    remote.fetch(TARGET, tmp_path / "logs", tmp_path / "state.json", skip_processed=True)
    remote.list.assert_called_once_with("name = 'ioc_state.json'")


def test_create_update_and_reject_duplicate_state(tmp_path):
    remote = drive()
    path = tmp_path / "state.json"
    write_json(path, empty_state())
    remote.list = Mock(side_effect=[[], [{"id": "existing"}], [{"id": "a"}, {"id": "b"}]])
    remote.upload(path)
    assert remote.request.call_args.args == ("POST", UPLOAD)
    assert b'"parents": ["private-folder"]' in remote.request.call_args.kwargs["data"]
    remote.upload(path)
    assert remote.request.call_args.args == ("PATCH", f"{UPLOAD}/existing")
    with pytest.raises(RuntimeError, match="multiple"):
        remote.upload(path)


def test_list_uses_parent_and_page_token():
    remote = drive()
    captured = []
    pages = iter([{"nextPageToken": "p2"}, {"files": [{"id": "archive-1", "name": "x"}]}])

    def request(*args, params):
        captured.append(dict(params))
        return Mock(json=Mock(return_value=next(pages)))

    remote.request = request
    assert list(remote.list("name = 'x'")) == [{"id": "archive-1", "name": "x"}]
    assert captured[0]["q"] == "'private-folder' in parents and trashed = false and (name = 'x')"
    assert captured[1]["pageToken"] == "p2"


def test_verified_web_batch_names(tmp_path):
    from datetime import date

    names = [
        "galah-ny-20261203T004521Z-s00000000001796258468-o000000000000-274e7047134620d7.jsonl.gz",
        "web-decoy-20261203T175953Z-s02392728136788151585-o000004789893-705bfeba62ca13cd.jsonl.gz",
        "web-decoy-app-20261203T152706Z-s00993391117116543304-o000000031852-a82d088e73956522.jsonl.gz",
    ]
    remote = drive()
    remote.list = Mock(side_effect=[[], [{"id": str(i), "name": name} for i, name in enumerate(names)]])
    remote.download = Mock()
    target = date(2026, 12, 2)
    remote.fetch(target, tmp_path / "logs", tmp_path / "state.json")
    assert {call.args[1].name for call in remote.download.call_args_list} == {
        f"{name.split('-2026', 1)[0]}-{target}-{name}" for name in names
    }


def test_fetch_receipts_for_both_sensors(tmp_path):
    remote = drive()
    streams = ["fetched-payloads-cowrie-hybrid", "fetched-payloads-cowrie-ny-sensor-01"]
    names = [batch(stream, TARGET + timedelta(days=1)) for stream in streams]
    remote.list = Mock(side_effect=[[], [{"id": str(i), "name": name} for i, name in enumerate(names)]])
    remote.download = Mock()
    remote.fetch(TARGET, tmp_path / "logs", tmp_path / "state.json")
    assert {call.args[1].name for call in remote.download.call_args_list} == {
        f"{stream}-{TARGET}-{name}" for stream, name in zip(streams, names)
    }
    assert all(f"{stream}-20261129T" in remote.list.call_args.args[0] for stream in streams)
