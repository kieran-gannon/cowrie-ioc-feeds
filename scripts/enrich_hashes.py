"""Enrich observed hashes with public MalwareBazaar metadata."""
import argparse
import os
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import requests

from .common import read_state, timestamp, utc, write_json

ENDPOINT = "https://mb-api.abuse.ch/api/v1/"


def lookup(digest, headers, post, sleep):
    for delay in (2, 5, None):
        sleep(0.5)
        try:
            response = post(ENDPOINT, data={"query": "get_info", "hash": digest},
                            headers=headers, timeout=10, allow_redirects=False)
            code = response.status_code
            if code == 200:
                payload = response.json()
                if isinstance(payload, dict):
                    if payload.get("query_status") == "hash_not_found":
                        return {"status": "not_found"}
                    entries = payload.get("data")
                    if (payload.get("query_status") == "ok" and isinstance(entries, list)
                            and entries and isinstance(entries[0], dict)):
                        item = entries[0]
                        tags = item.get("tags")
                        return {
                            "status": "found",
                            "signature": item["signature"] if isinstance(item.get("signature"), str) else None,
                            "file_type": item["file_type"] if isinstance(item.get("file_type"), str) else None,
                            "tags": sorted({tag for tag in tags if isinstance(tag, str)}) if isinstance(tags, list) else [],
                            "reference_url": f"https://bazaar.abuse.ch/sample/{digest}/",
                        }
                break
            if code != 429 and not 500 <= code <= 599:
                break
        except requests.RequestException:
            pass
        except ValueError:
            break
        if delay is None:
            break
        sleep(delay)
    print("warning: MalwareBazaar lookup failed; leaving hash pending", file=sys.stderr)
    return {"status": "pending"}


def enrich(state, max_lookups=50, *, now=None, post=None, sleep=None):
    now = now or datetime.now(UTC)
    post = post or requests.post
    sleep = sleep or time.sleep
    headers = {"User-Agent": "cowrie-ioc-feeds/1.0"}
    if auth := os.getenv("MALWAREBAZAAR_AUTH_KEY"):
        headers["Auth-Key"] = auth
    cache = state["enrichment_cache"]
    remaining = max(0, min(max_lookups, 50))
    for digest in sorted(state["hashes"]):
        prior = cache.get(digest, {})
        if prior.get("status") == "found":
            continue
        if prior.get("status") == "not_found" and timestamp(prior["checked_at_utc"]) >= now - timedelta(days=7):
            continue
        if remaining:
            remaining -= 1
            cache[digest] = {"provider": "malwarebazaar", "checked_at_utc": utc(now),
                             **lookup(digest, headers, post, sleep)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-path", type=Path, required=True)
    parser.add_argument("--max-lookups", type=int, default=50)
    parser.add_argument("--skip", action="store_true")
    args = parser.parse_args()
    if not args.skip:
        state = read_state(args.state_path)
        enrich(state, args.max_lookups)
        write_json(args.state_path, state)


if __name__ == "__main__":
    main()
