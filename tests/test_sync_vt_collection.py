from unittest.mock import MagicMock, Mock

import pytest

from scripts.sync_vt_collection import API, sync


def test_sync_only_appends_valid_missing_hashes_across_pages():
    session = Mock()
    session.get.side_effect = [
        Mock(status_code=200, json=lambda: {
            "data": [{"type": "file", "id": "a" * 64}],
            "links": {"next": "unused"}, "meta": {"cursor": "page-2"},
        }),
        Mock(status_code=200, json=lambda: {"data": [{"type": "file", "id": "b" * 64}]}),
    ]
    session.post.return_value.status_code = 200
    feed = {"items": [{"sha256": item} for item in ("a" * 64, "b" * 64, "c" * 64, "c" * 64, "bad")]}
    assert sync(session, "test", feed) == 1
    assert session.get.call_args.kwargs["params"]["cursor"] == "page-2"
    session.post.assert_called_once_with(
        f"{API}/test/files", json={"data": [{"type": "file", "id": "c" * 64}]},
        timeout=20, allow_redirects=False,
    )


def test_failed_read_does_not_write():
    session = Mock()
    session.get.return_value.status_code = 403
    with pytest.raises(RuntimeError, match="HTTP 403"):
        sync(session, "test", {"items": [{"sha256": "a" * 64}]})
    session.post.assert_not_called()


def test_empty_feed_reports_skip_without_api_call(tmp_path, monkeypatch, capsys):
    from scripts import sync_vt_collection as worker

    feed = tmp_path / "dist" / "feeds"
    feed.mkdir(parents=True)
    (feed / "malware-hashes.json").write_text('{"items":[{"sha256":null},{}]}')
    summary = tmp_path / "summary"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("VT_COLLECTION_API_KEY", "test-key")
    session = Mock()
    monkeypatch.setattr(worker.requests, "Session", session)
    assert worker.main() == 0
    assert "no valid file hashes" in capsys.readouterr().out
    assert "no valid file hashes" in summary.read_text()
    session.assert_not_called()


def test_failed_sync_marks_run_summary(tmp_path, monkeypatch, capsys):
    import json

    from scripts import sync_vt_collection as worker

    feed = tmp_path / "dist" / "feeds"
    feed.mkdir(parents=True)
    (feed / "malware-hashes.json").write_text(json.dumps({"items": [{"sha256": "a" * 64}]}))
    summary = tmp_path / "summary"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("VT_COLLECTION_API_KEY", "test-key")
    monkeypatch.setenv("VT_COLLECTION_ID", "test")
    monkeypatch.setattr(worker.requests, "Session", MagicMock())
    monkeypatch.setattr(worker, "sync", Mock(side_effect=RuntimeError("VirusTotal collection read returned HTTP 403")))
    assert worker.main() == 1
    assert "::warning::VirusTotal collection read returned HTTP 403" in capsys.readouterr().out
    assert "HTTP 403" in summary.read_text()
    assert "test-key" not in summary.read_text()
