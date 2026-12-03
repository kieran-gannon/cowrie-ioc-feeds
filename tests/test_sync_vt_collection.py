from unittest.mock import Mock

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
