import hashlib
import json
from datetime import timedelta
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, Mock

import pytest

from conftest import TARGET
from scripts.common import empty_state, read_state, write_json
from scripts import fetch_drive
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
    remote.read_remote_state = Mock(side_effect=lambda file_id, filename: write_json(Path(filename), state))
    remote.fetch(TARGET, tmp_path / "logs", tmp_path / "state.json", skip_processed=True)
    remote.list.assert_called_once_with("name = 'ioc_state.json'")


def test_create_update_and_reject_duplicate_state(tmp_path):
    remote = drive()
    path = tmp_path / "state.json"
    write_json(path, empty_state())
    remote.list = Mock(side_effect=[[], [{"id": "existing"}], [{"id": "a"}, {"id": "b"}]])
    remote.read_remote_state = Mock(side_effect=lambda file_id, dest: dest.write_bytes(path.read_bytes()))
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
    streams = ["fetched-payloads-sg", "fetched-payloads-ny"]
    names = [batch(stream, TARGET + timedelta(days=1)) for stream in streams]
    remote.list = Mock(side_effect=[[], [{"id": str(i), "name": name} for i, name in enumerate(names)]])
    remote.download = Mock()
    remote.fetch(TARGET, tmp_path / "logs", tmp_path / "state.json")
    assert {call.args[1].name for call in remote.download.call_args_list} == {
        f"{stream}-{TARGET}-{name}" for stream, name in zip(streams, names)
    }
    assert all(f"{stream}-20261129T" in remote.list.call_args.args[0] for stream in streams)


def test_retry_after_and_token_refresh_rewind_patch(monkeypatch):
    remote = drive()
    remote.token = "first"
    responses = [Mock(status_code=429, headers={"Retry-After": "4"}),
                 Mock(status_code=401), Mock(status_code=200)]
    body = BytesIO(b"payload")
    calls = []

    def patch(method, url, **kwargs):
        calls.append((kwargs["data"].read(), kwargs["headers"]["Authorization"]))
        return responses.pop(0)

    remote.session = Mock(request=Mock(side_effect=patch))
    remote.refresh = Mock(side_effect=lambda old: setattr(remote, "token", "refreshed"))
    remote.request = Drive.request.__get__(remote)
    sleep = Mock()
    monkeypatch.setattr(fetch_drive.time, "sleep", sleep)
    assert remote.request("PATCH", UPLOAD, data=body).status_code == 200
    sleep.assert_called_once_with(4)
    remote.refresh.assert_called_once_with("first")
    assert calls == [(b"payload", "Bearer first"), (b"payload", "Bearer first"),
                     (b"payload", "Bearer refreshed")]


def test_invalid_primary_state_falls_back_to_verified_backup(tmp_path):
    remote = drive()
    backup = tmp_path / "fixture.json"
    state = empty_state()
    state["processed_dates"] = [str(TARGET)]
    write_json(backup, state)
    blob = backup.read_bytes()
    remote.list = Mock(side_effect=[[{"id": "primary"}], [{"id": "previous"}]])
    metadata = MagicMock()
    metadata.__enter__.return_value.json.return_value = {
        "size": str(len(blob)), "md5Checksum": hashlib.md5(blob, usedforsecurity=False).hexdigest(),
    }
    remote.request.return_value = metadata
    remote.download = Mock(side_effect=lambda key, path: path.write_bytes(blob if key == "previous" else b"{"))
    output = tmp_path / "ioc_state.json"
    remote.fetch(TARGET, tmp_path / "logs", output, skip_processed=True)
    assert output.read_bytes() == blob


def test_state_upload_saves_previous_before_replacing_primary(tmp_path):
    remote = drive()
    old = empty_state()
    path = tmp_path / "state.json"
    new = empty_state()
    new["processed_dates"] = [str(TARGET)]
    write_json(path, new)
    remote.list = Mock(side_effect=[[{"id": "primary"}], [{"id": "previous"}]])
    remote.read_remote_state = Mock(side_effect=lambda key, output: write_json(output, old))
    actual = []

    def record(method, url, **kwargs):
        actual.append((method, url, json.load(kwargs["data"])))

    remote.request = Mock(side_effect=record)
    remote.upload(path)
    assert actual == [("PATCH", f"{UPLOAD}/previous", old), ("PATCH", f"{UPLOAD}/primary", new)]


def test_download_retries_checksum_mismatch_and_commits_verified_bytes(tmp_path, monkeypatch):
    remote = drive()
    responses = [b"incomplete", b"complete archive"]
    correct = responses[-1]
    meta = {"size": str(len(correct)), "md5Checksum": hashlib.md5(correct, usedforsecurity=False).hexdigest()}

    def request(*args, **kwargs):
        response = MagicMock()
        response.__enter__.return_value.iter_content.return_value = [responses.pop(0)]
        return response

    remote.request = Mock(side_effect=request)
    sleep = Mock()
    monkeypatch.setattr(fetch_drive.time, "sleep", sleep)
    destination = tmp_path / "archive.jsonl.gz"
    remote.download("fixture", destination, meta)
    assert destination.read_bytes() == correct
    assert remote.request.call_count == 2
    sleep.assert_called_once()
