"""Write the public feeds and their integrity manifest."""
import argparse
import csv
import hashlib
import ipaddress
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .ai_signals import IP_FEEDS
from .common import URL, day, defang, midnight, read_state, site_url, trim_url, utc, write_json
from .extract_iocs import window_rows

IP_COLUMNS = "ip first_seen_utc last_seen_utc hit_count session_count tags mitre defanged_urls sha256".split()
HASH_COLUMNS = ("sha256 first_seen_utc last_seen_utc hit_count signature file_type mb_status mb_url "
                "defanged_urls mitre source_types parent_sha256").split()


def defang_match(match):
    original = match.group()
    trimmed = trim_url(original)
    return defang(trimmed) + original[len(trimmed):]


def safe_values(value):
    if isinstance(value, str):
        return URL.sub(defang_match, value)
    if isinstance(value, list):
        return [safe_values(item) for item in value]
    if isinstance(value, dict):
        return {key: safe_values(item) for key, item in value.items()}
    return value


def csv_cell(value):
    if isinstance(value, list):
        value = ";".join(map(str, value))
    # Spreadsheet programs evaluate formula-like prefixes in untrusted text.
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        value = "'" + value
    return value


def export(state, target, out_dir, *, now=None, base=None):
    out_dir.mkdir(parents=True, exist_ok=True)
    generated = utc(now or datetime.now(UTC))
    source = site_url(base)
    files = []

    def record(name, ttl, count):
        data = (out_dir / name).read_bytes()
        files.append({"name": name, "path": f"feeds/{name}", "format": name.rsplit(".", 1)[1],
                      "ttl": ttl, "count": count, "bytes": len(data),
                      "sha256": hashlib.sha256(data).hexdigest()})

    def structured(feed, days, rows, columns=None):
        rows = safe_values(rows)
        ttl = f"{days}d" if days else "permanent"
        write_json(out_dir / f"{feed}.json", {
            "schema_version": "1.0", "feed": feed, "generated_at_utc": generated,
            "window_days": days, "count": len(rows), "items": rows,
        })
        record(f"{feed}.json", ttl, len(rows))
        if columns:
            with (out_dir / f"{feed}.csv").open("w", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle, lineterminator="\n")
                writer.writerow(columns)
                writer.writerows([csv_cell(row.get(column)) for column in columns] for row in rows)
            record(f"{feed}.csv", ttl, len(rows))

    for label, days in (("24h", 1), ("7d", 7)):
        feed = f"high-confidence-ips-{label}"
        start = midnight(target - timedelta(days=days - 1))
        end = midnight(target + timedelta(days=1)) - timedelta(seconds=1)
        addresses = sorted(window_rows(state, target, "ips", days,
                                       lambda row: row["high_confidence"]))
        header = [
            f"# feed: {feed}", f"# generated_at_utc: {generated}",
            f"# utc_window: {utc(start)} .. {utc(end)}", f"# ttl_hours: {days * 24}",
            f"# count: {len(addresses)}", f"# source: {source}",
            "# policy: post-auth/payload/decoy-abuse only; loopback, self-IP & benign scanners excluded",
        ]
        name = f"{feed}.txt"
        (out_dir / name).write_text("\n".join(header + addresses) + "\n",
                                    encoding="utf-8", newline="\n")
        record(name, label, len(addresses))

    for feed, days, tag in (("gpu-miner-iocs", 30, "gpu-lure"),
                            ("ollama-abusers-7d", 7, "ollama-abuse"),
                            ("docker-escapes-7d", 7, "docker-escape")):
        items = window_rows(state, target, "ips", days, lambda row: tag in row["tags"])
        rows = []
        for address, row in sorted(items.items()):
            rows.append({"ip": address, **{key: row[key] for key in
                         ("first_seen_utc", "last_seen_utc", "hit_count", "session_count", "ports", "tags", "mitre")},
                         "defanged_urls": row["sample_urls_defanged"], "sha256": row["sample_hashes"]})
        structured(feed, days, rows, IP_COLUMNS)

    delivery = window_rows(state, target, "payload_delivery", 7)
    structured("payload-delivery-7d", 7, [
        {"host_defanged": row["hosts"][0], "url_defanged": url,
         "first_seen_utc": row["first_seen_utc"], "last_seen_utc": row["last_seen_utc"],
         "session_count": len(row["sessions"]), "outcomes": row["outcomes"], "sha256": row["sha256"],
         "services": row.get("services", []),
         "shared_hosting": row.get("shared_hosting", False)}
        for url, row in sorted(delivery.items())
    ], "host_defanged url_defanged first_seen_utc last_seen_utc session_count outcomes sha256 services shared_hosting".split())

    hashes = window_rows(state, target, "hashes")
    rows = []
    for digest, row in sorted(hashes.items()):
        enrichment = state["enrichment_cache"].get(digest, {})
        rows.append({"sha256": digest, **row, "mb_status": enrichment.get("status", "pending"),
                     "source_types": row.get("source_types", []),
                     "parent_sha256": row.get("parent_sha256", []),
                     "signature": enrichment.get("signature"), "file_type": enrichment.get("file_type"),
                     "mb_url": enrichment.get("reference_url"), "mb_tags": enrichment.get("tags", [])})
    structured("malware-hashes", None, rows, HASH_COLUMNS)

    for feed in (*IP_FEEDS, "ai-payload-urls", "ai-sha256"):
        field = {"ai-payload-urls": "url_defanged", "ai-sha256": "sha256"}.get(feed, "ip")
        days = None if field == "sha256" else 7
        items = window_rows(state, target, feed, days)
        rows = [{**row, field: key} for key, row in sorted(items.items())]
        if field == "sha256":
            for row in rows:
                enrichment = state["enrichment_cache"].get(row[field], {})
                row.update(mb_status=enrichment.get("status", "pending"),
                           mb_url=enrichment.get("reference_url"))
        structured(feed, days, rows)
        name = f"{feed}.txt"
        (out_dir / name).write_text("".join(f"{key}\n" for key in sorted(items)), encoding="utf-8")
        record(name, f"{days}d" if days else "permanent", len(items))

    fingerprints = window_rows(state, target, "hassh", 7)
    structured("hassh-7d", 7, [{"hassh": key, **row} for key, row in sorted(fingerprints.items())])
    hygiene = state["days"].get(target.isoformat(), {}).get("hygiene", {})
    manifest = {"generated_at_utc": generated, "latest_utc_date": target.isoformat(),
                "sensor_region": state.get("sensor_region", "Singapore"),
                "site_base_url": source, "hygiene_summary": {
                    field: hygiene.get(field, 0) for field in
                    ("raw_events", "excluded_noise", "excluded_benign_scanners", "parse_errors")
                }, "feeds": files}
    write_json(out_dir / "manifest.json", manifest)
    return manifest


def validate(dist):
    for path in (dist / "index.html", dist / "feeds/manifest.json"):
        if path.stat().st_size == 0:
            raise ValueError(f"empty output: {path}")
    for path in (dist / "feeds").glob("*.txt"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#"):
                if path.stem == "ai-sha256":
                    if not re.fullmatch(r"[0-9a-f]{64}", line):
                        raise ValueError("invalid AI sample digest")
                elif path.stem == "ai-payload-urls":
                    if not re.fullmatch(r"hxxps?://[^\s]+", line):
                        raise ValueError("invalid defanged AI payload URL")
                else:
                    ipaddress.ip_address(line)
    manifest = json.loads((dist / "feeds/manifest.json").read_text(encoding="utf-8"))
    index = (dist / "index.html").read_text(encoding="utf-8")
    listing = dist / "reports" / "index.html"
    listing = listing.read_text(encoding="utf-8") if listing.is_file() else ""
    for entry in manifest.get("reports", []):
        if not re.fullmatch(r"reports/\d{4}-\d{2}-\d{2}\.html", str(entry.get("path", ""))):
            raise ValueError("invalid report path")
        page = dist / entry["path"]
        if not page.is_file() or page.stat().st_size == 0:
            raise ValueError(f"missing report page: {page}")
        if "<script" in page.read_text(encoding="utf-8").lower():
            raise ValueError(f"unescaped script in {page}")
        # The front page carries only the newest reports; the rest are listed on
        # the all-reports page, which links them relative to reports/.
        if (f'href="{entry["path"]}"' not in index
                and f'href="{page.name}"' not in listing):
            raise ValueError(f"report not linked from index: {entry['path']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", required=True, type=day)
    parser.add_argument("--state-path", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, default=Path("dist/feeds"))
    args = parser.parse_args()
    export(read_state(args.state_path), args.date, args.out_dir)


if __name__ == "__main__":
    main()
