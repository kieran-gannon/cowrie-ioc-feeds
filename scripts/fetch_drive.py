"""Download daily Google Drive batches and transfer private IOC state."""
import argparse
import hashlib
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

import requests

from .common import SERVICES, day, empty_state, read_state, stream_for, write_json

FILES = "https://www.googleapis.com/drive/v3/files"
UPLOAD = "https://www.googleapis.com/upload/drive/v3/files"
TOKEN = "https://oauth2.googleapis.com/token"
ID = re.compile(r"[A-Za-z0-9_-]+")
BATCH = re.compile(
    "(" + "|".join(map(re.escape, SERVICES)) + r")-(\d{8})T\d{6}Z-s\d{20}-o\d{12}-[0-9a-f]{16}\.jsonl\.gz"
)
STATE_NAME = "ioc_state.json"


class Drive:
    def __init__(self):
        self.folder = os.getenv("DRIVE_FOLDER_ID", "")
        if not ID.fullmatch(self.folder):
            raise ValueError("DRIVE_FOLDER_ID is missing or invalid")
        credentials = json.loads(os.getenv("DRIVE_OAUTH_JSON", "{}"))
        fields = ("client_id", "client_secret", "refresh_token")
        if not all(credentials.get(key) for key in fields):
            raise ValueError("DRIVE_OAUTH_JSON is missing OAuth credentials")
        self.session = requests.Session()
        try:
            response = self.session.post(TOKEN, timeout=30, allow_redirects=False,
                                         data={"grant_type": "refresh_token",
                                               **{key: credentials[key] for key in fields}})
            if response.status_code != 200:
                raise ValueError("token rejected")
            self.session.headers["Authorization"] = "Bearer " + response.json()["access_token"]
        except (requests.RequestException, KeyError, ValueError):
            raise RuntimeError("Google Drive OAuth refresh failed") from None

    def request(self, method, url, **kwargs):
        try:
            response = self.session.request(method, url, timeout=60, allow_redirects=False, **kwargs)
            if not 200 <= response.status_code < 300:
                raise RuntimeError(f"Google Drive {method} failed (HTTP {response.status_code})")
            return response
        except requests.RequestException:
            raise RuntimeError(f"Google Drive {method} request failed") from None

    def list(self, condition):
        params = {"q": f"'{self.folder}' in parents and trashed = false and ({condition})",
                  "pageSize": 1000, "fields": "nextPageToken,incompleteSearch,files(id,name)",
                  "supportsAllDrives": "true", "includeItemsFromAllDrives": "true"}
        while True:
            page = self.request("GET", FILES, params=params).json()
            if page.get("incompleteSearch"):
                raise RuntimeError("Google Drive returned an incomplete listing")
            for file in page.get("files", []):
                if not ID.fullmatch(file["id"]):
                    raise ValueError("invalid Drive file ID")
                yield file
            if not page.get("nextPageToken"):
                break
            params["pageToken"] = page["nextPageToken"]

    def state_file(self):
        found = list(self.list(f"name = '{STATE_NAME}'"))
        if len(found) > 1:
            raise RuntimeError("multiple ioc_state.json files in the Drive folder")
        return found[0]["id"] if found else None

    def download(self, file_id, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.request("GET", f"{FILES}/{file_id}", stream=True,
                          params={"alt": "media", "supportsAllDrives": "true"}) as response:
            with path.open("wb") as output:
                for chunk in response.iter_content(128 * 1024):
                    output.write(chunk)

    def fetch(self, target, directory, state_path, *, skip_processed=False):
        if file_id := self.state_file():
            self.download(file_id, state_path)
        else:
            print("Google Drive state missing; initializing v1 state", file=sys.stderr)
            write_json(state_path, empty_state())
        state = read_state(state_path)
        if skip_processed and target.isoformat() in state["processed_dates"]:
            return

        # Exporters name a batch by capture time. Include next-day batches
        # across midnight, then let extraction filter individual event dates.
        stamp_days = {value.strftime("%Y%m%d") for value in (target, target + timedelta(days=1))}
        prefixes = [f"{stream}-{stamp}T" for stream in SERVICES for stamp in sorted(stamp_days)]
        prefixes += [f"{stream}-{target}" for stream in SERVICES]
        condition = " or ".join(f"name contains '{prefix}'" for prefix in prefixes)
        seen = set()
        downloads = []
        for file in sorted(self.list(condition), key=lambda item: (item["name"], item["id"])):
            name = file["name"]
            if "/" in name or "\\" in name or name in seen:
                continue
            if match := BATCH.fullmatch(name):
                if match[2] not in stamp_days:
                    continue
                staged = f"{match[1]}-{target}-{name}"
            elif stream_for(name, target):
                staged = name
            else:
                continue
            seen.add(name)
            subdir = hashlib.sha256(file["id"].encode()).hexdigest()
            downloads.append((file["id"], directory / subdir / staged))
        print(f"Google Drive: downloading {len(downloads)} batches for {target}", flush=True)
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = pool.map(lambda batch: self.download(*batch), downloads)
            for number, _ in enumerate(results, 1):
                if number % 100 == 0 or number == len(downloads):
                    print(f"Google Drive: downloaded {number}/{len(downloads)} batches", flush=True)

    def upload(self, path):
        if not path.is_file():
            raise FileNotFoundError(path)
        read_state(path)
        if file_id := self.state_file():
            with path.open("rb") as body:
                self.request("PATCH", f"{UPLOAD}/{file_id}", data=body,
                             headers={"Content-Type": "application/json"},
                             params={"uploadType": "media", "supportsAllDrives": "true"})
        else:
            # Drive expects multipart/related for metadata plus initial content.
            data = path.read_bytes()
            boundary = "cowrie-" + hashlib.sha256(data).hexdigest()
            metadata = json.dumps({"name": STATE_NAME, "parents": [self.folder],
                                   "mimeType": "application/json"}).encode()
            delimiter = f"--{boundary}".encode()
            body = (delimiter + b"\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n"
                    + metadata + b"\r\n" + delimiter + b"\r\nContent-Type: application/json\r\n\r\n"
                    + data + b"\r\n" + delimiter + b"--\r\n")
            self.request("POST", UPLOAD, data=body,
                         headers={"Content-Type": f"multipart/related; boundary={boundary}"},
                         params={"uploadType": "multipart", "supportsAllDrives": "true"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", type=day)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--state-path", type=Path, required=True)
    parser.add_argument("--upload-state", action="store_true")
    args = parser.parse_args()
    if args.upload_state:
        Drive().upload(args.state_path)
    else:
        if args.date is None or args.out_dir is None:
            parser.error("--date and --out-dir are required for downloads")
        Drive().fetch(args.date, args.out_dir, args.state_path)


if __name__ == "__main__":
    main()
