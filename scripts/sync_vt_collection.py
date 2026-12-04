"""Append newly published file hashes to an existing VirusTotal collection."""

import json
import os
from pathlib import Path
import re
import sys

import requests

API = "https://www.virustotal.com/api/v3/collections"
SHA256 = re.compile(r"[a-f0-9]{64}")


def feed_hashes(feed):
    return {value for row in feed["items"]
            if isinstance(row, dict) and isinstance(value := row.get("sha256"), str)
            and SHA256.fullmatch(value)}


def sync(session, collection, feed):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", collection):
        raise ValueError("Invalid VirusTotal collection ID")
    hashes = feed_hashes(feed)
    if not hashes:
        return 0

    endpoint = f"{API}/{collection}"
    params = {"limit": 40}
    seen_cursors = set()
    existing = set()
    while True:
        response = session.get(f"{endpoint}/relationships/files", params=params,
                               timeout=20, allow_redirects=False)
        if response.status_code != 200:
            raise RuntimeError(f"VirusTotal collection read returned HTTP {response.status_code}")
        page = response.json()
        existing.update(item["id"] for item in page["data"] if item["type"] == "file")
        if not page.get("links", {}).get("next"):
            break
        cursor = page.get("meta", {}).get("cursor")
        if not cursor or cursor in seen_cursors:
            raise RuntimeError("VirusTotal collection pagination did not advance")
        seen_cursors.add(cursor)
        params = {"limit": 40, "cursor": cursor}

    missing = sorted(hashes - existing)
    for start in range(0, len(missing), 20):
        response = session.post(
            f"{endpoint}/files",
            json={"data": [{"type": "file", "id": digest} for digest in missing[start:start + 20]]},
            timeout=20, allow_redirects=False,
        )
        if response.status_code != 200:
            raise RuntimeError(f"VirusTotal collection update returned HTTP {response.status_code}")
    return len(missing)


def report(message, *, warn=False):
    prefix = "::warning::" if warn and os.getenv("GITHUB_ACTIONS") == "true" else ""
    print(prefix + message)
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        try:
            with Path(summary).open("a", encoding="utf-8") as output:
                print(f"### VirusTotal Collection\n\n{message}", file=output)
        except OSError:
            print("Could not write the GitHub Actions step summary.", file=sys.stderr)


def main():
    key = os.getenv("VT_COLLECTION_API_KEY")
    if not key:
        report("VirusTotal collection sync skipped. Repository secret is unset.", warn=True)
        return 0
    try:
        feed = json.loads(Path("dist/feeds/malware-hashes.json").read_text(encoding="utf-8"))
        count = len(feed_hashes(feed))
        if not count:
            report("VirusTotal collection sync skipped. The feed contains no valid file hashes.")
            return 0
        with requests.Session() as session:
            session.headers["x-apikey"] = key
            added = sync(session, os.environ["VT_COLLECTION_ID"], feed)
    except RuntimeError as exc:
        report(str(exc), warn=True)
        return 1
    except (OSError, ValueError, TypeError, KeyError, requests.RequestException):
        report("Could not sync the VirusTotal collection. Check the feed and API configuration.", warn=True)
        return 1
    report(f"VirusTotal collection: added {added} file hashes out of {count} eligible feed hashes.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
