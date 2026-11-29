from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
import requests

from scripts.common import empty_state, utc
from scripts.enrich_hashes import enrich

NOW = datetime(2026, 11, 29, tzinfo=UTC)


def test_enrichment_found_not_found_and_bound(monkeypatch):
    monkeypatch.setenv("MALWAREBAZAAR_AUTH_KEY", "fixture-key")
    state = empty_state()
    keys = ["a" * 64, "b" * 64, "c" * 64]
    state["hashes"] = dict.fromkeys(keys, {})
    found = Mock(status_code=200)
    found.json.return_value = {"query_status": "ok", "data": [{"signature": "XMRig", "tags": ["miner"]}]}
    absent = Mock(status_code=200)
    absent.json.return_value = {"query_status": "hash_not_found"}
    post = Mock(side_effect=[found, absent])
    enrich(state, 1, now=NOW, post=post, sleep=Mock())
    assert post.call_args.kwargs["headers"]["Auth-Key"] == "fixture-key"
    assert post.call_args.kwargs["data"]["hash"] == keys[0]
    enrich(state, 1, now=NOW, post=post, sleep=Mock())
    assert post.call_args.kwargs["data"]["hash"] == keys[1]
    assert state["enrichment_cache"][keys[0]]["signature"] == "XMRig"
    assert state["enrichment_cache"][keys[1]]["status"] == "not_found"
    assert keys[2] not in state["enrichment_cache"]


@pytest.mark.parametrize("failure", [Mock(status_code=503), Mock(status_code=429), requests.Timeout()])
def test_retries_and_fail_open(failure):
    state = empty_state()
    state["hashes"]["a" * 64] = {}
    post = Mock(side_effect=[failure] * 3)
    sleep = Mock()
    enrich(state, now=NOW, post=post, sleep=sleep)
    assert post.call_count == 3
    assert [call.args[0] for call in sleep.call_args_list] == [0.5, 2, 0.5, 5, 0.5]
    assert state["enrichment_cache"]["a" * 64]["status"] == "pending"


def test_negative_cache_expires():
    state = empty_state()
    digest = "a" * 64
    state["hashes"][digest] = {}
    state["enrichment_cache"][digest] = {"status": "not_found", "checked_at_utc": utc(NOW - timedelta(days=7))}
    absent = Mock(status_code=200)
    absent.json.return_value = {"query_status": "hash_not_found"}
    post = Mock(return_value=absent)
    enrich(state, now=NOW, post=post, sleep=Mock())
    post.assert_not_called()
    enrich(state, now=NOW + timedelta(seconds=1), post=post, sleep=Mock())
    post.assert_called_once()
