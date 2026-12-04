"""Download daily Google Drive batches and transfer private IOC state."""
import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from threading import Lock
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

import requests

from .common import BATCH, RECEIPT_STREAMS, SERVICES, day, empty_state, read_state, stream_for, write_json

FILES = "https://www.googleapis.com/drive/v3/files"
UPLOAD = "https://www.googleapis.com/upload/drive/v3/files"
TOKEN = "https://oauth2.googleapis.com/token"
ID = re.compile(r"[A-Za-z0-9_-]+")
STATE_NAME = "ioc_state.json"
BACKUP_NAME = "ioc_state.prev.json"
DRIVE_ATTEMPTS = 4
RETRYABLE_STATUS = {429, 500, 502, 503, 504}


def retry_wait(response, attempt):
    retry_after = response.headers.get("Retry-After") if response is not None else None
    if retry_after:
        try:
            delay = int(retry_after)
        except ValueError:
            try:
                delay = (parsedate_to_datetime(retry_after) - datetime.now(timezone.utc)).total_seconds()
            except (ValueError, TypeError, OverflowError):
                delay = 2 ** attempt
        return min(30, max(0, delay))
    return 2 ** attempt


class StateIntegrityError(ValueError):
    """The downloaded state cannot be used to build a feed."""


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
        self.credentials = {key: credentials[key] for key in fields}
        self.refresh_lock = Lock()
        self.token = None
        self.refresh(None)

    def refresh(self, previous):
        with self.refresh_lock:
            if self.token != previous:
                return
            for attempt in range(DRIVE_ATTEMPTS):
                response = None
                try:
                    response = self.session.post(
                        TOKEN, timeout=30, allow_redirects=False,
                        data={"grant_type": "refresh_token", **self.credentials},
                    )
                    if response.status_code == 200:
                        token = response.json()["access_token"]
                        if not isinstance(token, str) or not token:
                            break
                        self.token = token
                        return
                    if response.status_code not in RETRYABLE_STATUS:
                        break
                except (KeyError, ValueError):
                    break
                except requests.RequestException:
                    pass
                finally:
                    if response is not None:
                        response.close()
                if attempt + 1 < DRIVE_ATTEMPTS:
                    time.sleep(retry_wait(response, attempt))
            raise RuntimeError("Google Drive OAuth refresh failed")

    def request(self, method, url, **kwargs):
        headers = dict(kwargs.pop("headers", {}))
        body = kwargs.get("data")
        offset = body.tell() if hasattr(body, "tell") else None
        refreshed = False
        for attempt in range(DRIVE_ATTEMPTS + 1):
            token = self.token
            if offset is not None:
                body.seek(offset)
            response = None
            try:
                response = self.session.request(
                    method, url, timeout=60, allow_redirects=False,
                    headers={**headers, "Authorization": "Bearer " + token}, **kwargs,
                )
            except requests.RequestException:
                if method not in {"GET", "PATCH"} or attempt >= DRIVE_ATTEMPTS - 1:
                    raise RuntimeError(f"Google Drive {method} request failed") from None
            if response is not None:
                code = response.status_code
                if 200 <= code < 300:
                    return response
                response.close()
                if code == 401 and not refreshed:
                    self.refresh(token)
                    refreshed = True
                    continue
                # A create can have committed despite a transient response.
                if method not in {"GET", "PATCH"} or code not in RETRYABLE_STATUS or attempt >= DRIVE_ATTEMPTS - 1:
                    raise RuntimeError(f"Google Drive {method} failed (HTTP {code})")
            time.sleep(retry_wait(response, attempt))
        raise RuntimeError(f"Google Drive {method} retry limit reached")

    def list(self, condition):
        params = {"q": f"'{self.folder}' in parents and trashed = false and ({condition})",
                  "pageSize": 1000, "fields": "nextPageToken,incompleteSearch,files(id,name,size,md5Checksum)",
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

    def state_file(self, name=STATE_NAME):
        found = list(self.list(f"name = '{name}'"))
        if len(found) > 1:
            raise RuntimeError(f"multiple {name} files in the Drive folder")
        return found[0]["id"] if found else None

    def download(self, file_id, path, metadata=None):
        path.parent.mkdir(parents=True, exist_ok=True)
        for attempt in range(DRIVE_ATTEMPTS):
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
                pending = Path(output.name)
            try:
                digest = hashlib.md5(usedforsecurity=False) if metadata else None
                size = 0
                with self.request("GET", f"{FILES}/{file_id}", stream=True,
                                  params={"alt": "media", "supportsAllDrives": "true"}) as response:
                    with pending.open("wb") as output:
                        for chunk in response.iter_content(128 * 1024):
                            output.write(chunk)
                            size += len(chunk)
                            if digest is not None:
                                digest.update(chunk)
                if digest is not None and (
                    metadata["size"] != str(size) or metadata["md5Checksum"] != digest.hexdigest()
                ):
                    if attempt + 1 == DRIVE_ATTEMPTS:
                        raise StateIntegrityError("Google Drive file integrity check failed")
                    time.sleep(2 ** attempt)
                    continue
                pending.replace(path)
                return
            except requests.RequestException:
                if attempt + 1 == DRIVE_ATTEMPTS:
                    raise RuntimeError("Google Drive download stream failed") from None
                time.sleep(2 ** attempt)
            finally:
                pending.unlink(missing_ok=True)

    def read_remote_state(self, file_id, path):
        with self.request("GET", f"{FILES}/{file_id}", params={
            "fields": "size,md5Checksum", "supportsAllDrives": "true",
        }) as response:
            metadata = response.json()
        with tempfile.TemporaryDirectory(dir=path.parent) as work:
            candidate = Path(work) / "state.json"
            self.download(file_id, candidate)
            with candidate.open("rb") as body:
                digest = hashlib.file_digest(body, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()
            if (metadata.get("size") != str(candidate.stat().st_size)
                    or metadata.get("md5Checksum") != digest):
                raise StateIntegrityError("Google Drive state integrity check failed")
            try:
                read_state(candidate)
            except (ValueError, UnicodeError, RecursionError) as error:
                raise StateIntegrityError("Google Drive state is invalid") from error
            candidate.replace(path)

    def fetch_state(self, state_path):
        state_path.parent.mkdir(parents=True, exist_ok=True)
        if file_id := self.state_file():
            try:
                self.read_remote_state(file_id, state_path)
            except StateIntegrityError:
                backup = self.state_file(BACKUP_NAME)
                if backup is None:
                    raise
                self.read_remote_state(backup, state_path)
                print("Google Drive primary state failed integrity; using the verified previous copy.",
                      file=sys.stderr)
        else:
            print("Google Drive state missing; initializing v1 state", file=sys.stderr)
            write_json(state_path, empty_state())
        return read_state(state_path)

    def fetch(self, target, directory, state_path, *, skip_processed=False):
        state = self.fetch_state(state_path)
        if not skip_processed or target.isoformat() not in state["processed_dates"]:
            self.fetch_logs(target, directory)

    def log_inventory(self, target, *, receipt_through=None):
        # Batch names carry the exporter timestamp. Receipt journals can contain
        # older observations, including the initial export of an existing file.
        next_day = target + timedelta(days=1)
        stamp_days = {value.strftime("%Y%m%d") for value in (target, next_day)}
        receipt_end = min(target + timedelta(days=7), max(next_day, receipt_through or next_day))
        receipt_days = {
            (target + timedelta(days=offset)).strftime("%Y%m%d")
            for offset in range((receipt_end - target).days + 1)
        }
        prefixes = [
            f"{stream}-{stamp}T" for stream in SERVICES
            for stamp in sorted(receipt_days if stream in RECEIPT_STREAMS else stamp_days)
        ]
        prefixes += [f"{stream}-{target}" for stream in SERVICES]
        condition = " or ".join(f"name contains '{prefix}'" for prefix in prefixes)
        seen = set()
        inventory = {}
        for file in sorted(self.list(condition), key=lambda item: (item["name"], item["id"])):
            name = file["name"]
            if "/" in name or "\\" in name or name in seen:
                continue
            if match := BATCH.fullmatch(name):
                allowed_days = receipt_days if match[1] in RECEIPT_STREAMS else stamp_days
                if match[2] not in allowed_days:
                    continue
                staged = f"{match[1]}-{target}-{name}"
            elif stream_for(name, target):
                staged = name
            else:
                continue
            seen.add(name)
            inventory[name] = (file, staged)
        return inventory

    def fetch_logs(self, target, directory, *, inventory=None):
        if inventory is None:
            inventory = self.log_inventory(target)
        downloads = []
        for file, staged in inventory.values():
            subdir = hashlib.sha256(file["id"].encode()).hexdigest()
            archive_path = directory / subdir / staged
            if {"size", "md5Checksum"} <= file.keys():
                downloads.append((file["id"], archive_path, file))
            else:
                downloads.append((file["id"], archive_path))
        print(f"Google Drive: downloading {len(downloads)} batches for {target}", flush=True)
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = pool.map(lambda batch: self.download(*batch), downloads)
            for number, _ in enumerate(results, 1):
                if number % 100 == 0 or number == len(downloads):
                    print(f"Google Drive: downloaded {number}/{len(downloads)} batches", flush=True)
        return len(downloads)

    def upload(self, path):
        if not path.is_file():
            raise FileNotFoundError(path)
        read_state(path)
        if file_id := self.state_file():
            with tempfile.TemporaryDirectory() as work:
                previous = Path(work) / STATE_NAME
                try:
                    self.read_remote_state(file_id, previous)
                except StateIntegrityError:
                    backup = self.state_file(BACKUP_NAME)
                    if backup is None:
                        raise
                    self.read_remote_state(backup, previous)
                else:
                    if previous.read_bytes() != path.read_bytes():
                        self.write_remote_state(previous, self.state_file(BACKUP_NAME), BACKUP_NAME)
        self.write_remote_state(path, file_id, STATE_NAME)

    def write_remote_state(self, path, file_id, name):
        if file_id:
            with path.open("rb") as body:
                self.request("PATCH", f"{UPLOAD}/{file_id}", data=body,
                             headers={"Content-Type": "application/json"},
                             params={"uploadType": "media", "supportsAllDrives": "true"})
        else:
            # Drive expects multipart/related for metadata plus initial content.
            data = path.read_bytes()
            boundary = "cowrie-" + hashlib.sha256(data).hexdigest()
            metadata = json.dumps({"name": name, "parents": [self.folder],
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
