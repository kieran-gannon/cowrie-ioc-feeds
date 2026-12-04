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


def test_late_archive_rebuilds_day_without_double_counting(tmp_path):
    from conftest import emit
    from scripts.build_all import archives_for_build

    class DriveFixture:
        def __init__(self):
            self.sources = {"first": "8.8.8.8"}
            self.downloads = 0

        def log_inventory(self, target, *, receipt_through=None):
            return dict(self.sources)

        def fetch_logs(self, target, directory, *, inventory):
            self.downloads += 1
            for name, ip in inventory.items():
                emit(directory, "cowrie-hybrid", target, [{
                    "eventid": "cowrie.login.failed", "src_ip": ip,
                    "session": name, "timestamp": f"{target}T10:00:00Z",
                }], suffix=f"-{name}")

    drive = DriveFixture()
    state = empty_state()
    assert archives_for_build(drive, TARGET, state, tmp_path)
    key = str(TARGET)
    assert set(state["days"][key]["ips"]) == {"8.8.8.8"}
    assert archives_for_build(drive, TARGET, state, tmp_path)
    assert drive.downloads == 1

    drive.sources["late"] = "9.9.9.9"
    assert archives_for_build(drive, TARGET, state, tmp_path)
    assert set(state["days"][key]["ips"]) == {"8.8.8.8", "9.9.9.9"}
    assert state["days"][key]["hygiene"]["raw_events"] == 2
    assert drive.downloads == 2

    del drive.sources["first"]
    assert archives_for_build(drive, TARGET, state, tmp_path)
    assert drive.downloads == 2
    assert set(state["days"][key]["ips"]) == {"8.8.8.8", "9.9.9.9"}


def test_corrupt_drive_archive_does_not_replace_processed_day(tmp_path):
    from copy import deepcopy

    import pytest

    from scripts.build_all import archives_for_build

    class CorruptDrive:
        def log_inventory(self, target, *, receipt_through=None):
            return {"original": {}, "late": {}}

        def fetch_logs(self, target, directory, *, inventory):
            (directory / f"cowrie-hybrid-{target}.jsonl.gz").write_bytes(b"invalid gzip")

    state = empty_state()
    state["days"][str(TARGET)] = {"drive_archives": ["original"], "ips": {"8.8.8.8": {}}}
    previous = deepcopy(state)
    with pytest.raises(RuntimeError, match="Unreadable Drive archive"):
        archives_for_build(CorruptDrive(), TARGET, state, tmp_path)
    assert state == previous


def test_receipts_exported_two_days_late_are_in_the_inventory(monkeypatch):
    from scripts.fetch_drive import Drive

    late = TARGET + timedelta(days=2)
    stamp = late.strftime("%Y%m%d")
    suffix = f"{stamp}T000000Z-s{'1' * 20}-o{'0' * 12}-{'a' * 16}.jsonl.gz"
    receipt = f"fetched-payloads-ny-{suffix}"
    unrelated = f"cowrie-hybrid-{suffix}"
    drive = object.__new__(Drive)

    def listing(condition):
        assert f"fetched-payloads-ny-{stamp}T" in condition
        assert f"cowrie-hybrid-{stamp}T" not in condition
        return [{"name": receipt, "id": "receipt"}, {"name": unrelated, "id": "other"}]

    monkeypatch.setattr(drive, "list", listing)
    inventory = drive.log_inventory(TARGET, receipt_through=late)
    assert set(inventory) == {receipt}
    assert inventory[receipt][1].startswith(f"fetched-payloads-ny-{TARGET}-")


def test_explicit_repair_keeps_current_publication_date(sample, tmp_path, monkeypatch):
    import json
    import sys

    from conftest import emit
    from scripts import build_all

    _, prior = sample
    publication_day = TARGET + timedelta(days=1)
    rebuilt = []

    class DriveFixture:
        def fetch_state(self, path):
            return prior

        def log_inventory(self, target, *, receipt_through=None):
            return {"fixture": {}}

        def fetch_logs(self, target, directory, *, inventory):
            rebuilt.append(target)
            directory.mkdir()
            emit(directory, "cowrie-hybrid", target, [{
                "eventid": "cowrie.login.failed", "src_ip": "8.8.8.8",
                "session": "fixture", "timestamp": f"{target}T10:00:00Z",
            }])

    monkeypatch.setattr(build_all, "Drive", DriveFixture)
    site = tmp_path / "dist"
    monkeypatch.setattr(sys, "argv", [
        "build_all", "--date", str(publication_day), "--reprocess-date", str(TARGET),
        "--dry-run", "--skip-enrichment", "--state-path", str(tmp_path / "state.json"),
        "--out-dir", str(site),
    ])
    build_all.main()
    assert rebuilt == [TARGET, publication_day]
    manifest = json.loads((site / "feeds" / "manifest.json").read_text())
    assert manifest["latest_utc_date"] == str(publication_day)
