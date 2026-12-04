from datetime import timedelta

from conftest import TARGET
from scripts.build_all import backfill_dates
from scripts.common import empty_state


def test_automatic_build_backfills_only_missing_recent_days():
    state = empty_state()
    old = str(TARGET - timedelta(days=20))
    recent = str(TARGET - timedelta(days=1))
    state["processed_dates"] = [old, recent]
    state["days"] = {old: {}, recent: {}}
    assert backfill_dates(TARGET, state) == [
        TARGET - timedelta(days=offset) for offset in (6, 5, 4, 3, 2, 0)
    ]


def test_first_build_does_not_backfill_before_initialization():
    assert backfill_dates(TARGET, empty_state()) == [TARGET]
