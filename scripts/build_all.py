"""Build and validate the feed directory before committing remote state."""
import argparse
import tempfile
from pathlib import Path

from .common import ROOT, day, read_state, write_json, yesterday
from .enrich_hashes import enrich
from .export_feeds import export, validate
from .extract_iocs import extract
from .fetch_drive import Drive
from .render_reports import load as load_reports, render_pages
from .render_site import render
from .theme import write_css


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", type=day, default=yesterday())
    parser.add_argument("--local-dir", type=Path, help="read logs and maintain state locally")
    parser.add_argument("--state-path", type=Path, default=Path(".work/ioc_state.json"))
    parser.add_argument("--out-dir", type=Path, default=Path("dist"))
    parser.add_argument("--dry-run", action="store_true", help="leave validated state local for a separate upload")
    parser.add_argument("--skip-enrichment", action="store_true")
    parser.add_argument("--force-reprocess", action="store_true")
    args = parser.parse_args()
    if args.local_dir is not None and not args.local_dir.is_dir():
        parser.error("--local-dir must be an existing directory")
    args.state_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="cowrie-ioc-") as work:
        remote = None
        log_dir = args.local_dir
        previous = args.state_path
        if log_dir is None:
            remote = Drive()
            log_dir = Path(work) / "logs"
            previous = Path(work) / "state.json"
            remote.fetch(args.date, log_dir, previous, skip_processed=not args.force_reprocess)
        state = read_state(previous)
        extract(args.date, log_dir, state, force=args.force_reprocess)
        if not args.skip_enrichment:
            enrich(state)
        manifest = export(state, args.date, args.out_dir / "feeds")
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
