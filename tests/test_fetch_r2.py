import json
from pathlib import Path
from unittest.mock import Mock

from botocore.exceptions import ClientError

from conftest import TARGET
from scripts.common import empty_state, read_state, write_json
from scripts.fetch_r2 import R2


def test_first_fetch_and_state_upload(tmp_path):
    remote = R2.__new__(R2)
    remote.bucket = "test"
    remote.state_key = "state/ioc_state.json"
    remote.prefix = "logs/"
    remote.client = Mock()
    path = tmp_path / "ioc_state.json"
    logs = tmp_path / "logs"
    basename = f"cowrie-hybrid-{TARGET}.jsonl"
    selected = [f"logs/a/{basename}", f"logs/b/{basename}"]
    remote.client.get_paginator.return_value.paginate.return_value = [
        {"Contents": [{"Key": key} for key in selected + ["logs/cowrie-hybrid-2026-11-27.jsonl"]]},
        {},
    ]

    def download(bucket, key, filename):
        assert bucket == "test"
        if key == remote.state_key:
            raise ClientError({"Error": {"Code": "404"}}, "GetObject")
        assert key in selected
        Path(filename).write_text(json.dumps({"key": key}))

    remote.client.download_file.side_effect = download
    remote.fetch(TARGET, logs, path)
    assert read_state(path) == empty_state()
    assert {json.loads(file.read_text())["key"] for file in logs.rglob(basename)} == set(selected)
    remote.upload(path)
    remote.client.upload_file.assert_called_once_with(
        str(path), "test", remote.state_key, ExtraArgs={"ContentType": "application/json"}
    )


def test_processed_remote_date_does_not_list_logs(tmp_path):
    remote = R2.__new__(R2)
    remote.bucket = "test"
    remote.state_key = "state/ioc_state.json"
    remote.client = Mock()
    state = empty_state()
    state["processed_dates"] = [str(TARGET)]
    remote.client.download_file.side_effect = lambda bucket, key, filename: write_json(Path(filename), state)
    remote.fetch(TARGET, tmp_path / "logs", tmp_path / "state.json", skip_processed=True)
    remote.client.get_paginator.assert_not_called()
