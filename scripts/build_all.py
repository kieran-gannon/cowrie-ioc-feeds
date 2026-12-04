"""Build and validate the feed directory before committing remote state."""
import argparse
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

from .common import ROOT, day, read_state, write_json, yesterday
from .enrich_hashes import enrich
from .export_feeds import export, validate
from .extract_iocs import extract
from .fetch_drive import Drive
from .render_reports import load as load_reports, render_pages
from .render_site import render
from .theme import write_css


def backfill_dates(target, state):
    """Recover missing days in the published seven-day window."""
    first_observed = min((day(value) for value in state["processed_dates"]), default=target)
    lower = max(first_observed, target - timedelta(days=6))
    return [
        current for offset in range((target - lower).days + 1)
        if (current := lower + timedelta(days=offset)).isoformat() not in state["days"]
    ]


def archives_for_build(remote, target, state, directory, *, force=False, receipt_through=None):
    """Reprocess a tracked day only when the available archives cover its prior input."""
    key = target.isoformat()
    bucket = state["days"].get(key)
    previous = None if bucket is None else bucket.get("drive_archives")
    if bucket is not None and previous is None and not force:
        return True
    inventory = remote.log_inventory(target, receipt_through=receipt_through)
    names = sorted(inventory)
    if previous is not None and not force:
        if not set(previous) <= inventory.keys():
            print(f"Drive archives disappeared for {target}; preserving prior IOC results.", file=sys.stderr)
            return True
        if previous == names:
            return True
    if not names:
        return False
    previous_counts = {table: len((bucket or {}).get(table, {}))
                       for table in ("ips", "hashes", "hassh", "payload_delivery")}
    remote.fetch_logs(target, directory, inventory=inventory)
    extract(target, directory, state, force=bucket is not None, strict_archives=True)
    current = state["days"][key]
    current["drive_archives"] = names
    if force:
        details = ", ".join(f"{table} {count} -> {len(current.get(table, {}))}"
                            for table, count in previous_counts.items())
        print(f"Reprocessed UTC day {target} from {len(names)} archives: {details}")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", type=day)
    parser.add_argument("--local-dir", type=Path, help="read logs and maintain state locally")
    parser.add_argument("--state-path", type=Path, default=Path(".work/ioc_state.json"))
    parser.add_argument("--out-dir", type=Path, default=Path("dist"))
    parser.add_argument("--dry-run", action="store_true", help="leave validated state local for a separate upload")
    parser.add_argument("--skip-enrichment", action="store_true")
    parser.add_argument("--force-reprocess", action="store_true")
    parser.add_argument("--reprocess-date", type=day, action="append", default=[],
                        help="Rebuild an earlier Drive day without changing the publication date")
    args = parser.parse_args()
    if args.local_dir is not None and not args.local_dir.is_dir():
        parser.error("--local-dir must be an existing directory")
    target = args.date or yesterday()
    repair_dates = set(args.reprocess_date)
    if repair_dates and (args.local_dir is not None or any(value > target for value in repair_dates)):
        parser.error("--reprocess-date requires Drive input and a day at or before the publication date")
    args.state_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="cowrie-ioc-") as work:
        remote = None
        if args.local_dir is not None:
            state = read_state(args.state_path)
            extract(target, args.local_dir, state, force=args.force_reprocess)
        else:
            remote = Drive()
            state = remote.fetch_state(Path(work) / "state.json")
            if args.date is None and not args.force_reprocess:
                dates = sorted(set(backfill_dates(target, state)) | {
                    day(key) for key, bucket in state["days"].items()
                    if "drive_archives" in bucket and target - timedelta(days=6) <= day(key) <= target
                })
            else:
                dates = [target] if args.force_reprocess or target.isoformat() not in state["days"] else []
            for current in sorted(set(dates) | repair_dates):
                directory = Path(work) / str(current)
                if not archives_for_build(
                    remote, current, state, directory,
                    force=current in repair_dates or (current == target and args.force_reprocess),
                    receipt_through=yesterday() + timedelta(days=1),
                ):
                    if current == target or current in repair_dates:
                        raise RuntimeError(f"No Drive archives for requested UTC day {current}")
                    print(f"Missing Drive archives for {current}; leaving that day available for retry.",
                          file=sys.stderr)
        if not args.skip_enrichment:
            enrich(state)
        manifest = export(state, target, args.out_dir / "feeds")
        reports = load_reports(ROOT / "reports")
        manifest["reports"] = render_pages(reports, args.out_dir, manifest["site_base_url"])
        write_json(args.out_dir / "feeds" / "manifest.json", manifest)
        write_css(args.out_dir)
        render(manifest, args.out_dir / "index.html", reports=manifest["reports"])
        validate(args.out_dir)
        write_json(args.state_path, state)
        if remote and not args.dry_run:
            remote.upload(args.state_path)


if __name__ == "__main__":
    main()
