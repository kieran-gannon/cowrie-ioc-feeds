"""Fetch date-partitioned log objects or transfer private rolling state."""
import argparse
import hashlib
import os
import sys
from pathlib import Path, PurePosixPath

from .common import day, empty_state, read_state, stream_for, write_json


class R2:
    def __init__(self):
        import boto3

        self.bucket = os.environ["R2_BUCKET"]
        self.state_key = os.getenv("R2_STATE_KEY") or "state/ioc_state.json"
        self.prefix = os.getenv("R2_LOG_PREFIX", "logs/")
        self.client = boto3.client(
            "s3", endpoint_url=os.environ["R2_ENDPOINT_URL"], region_name="auto",
            aws_access_key_id=os.environ["R2_ACCESS_KEY_ID"],
            aws_secret_access_key=os.environ["R2_SECRET_ACCESS_KEY"],
        )

    def fetch(self, target, directory, state_path, *, skip_processed=False):
        from botocore.exceptions import ClientError

        try:
            self.client.download_file(self.bucket, self.state_key, str(state_path))
        except ClientError as error:
            if str(error.response["Error"]["Code"]) not in {"404", "NoSuchKey", "NotFound"}:
                raise
            print("R2 state missing; initializing v1 state", file=sys.stderr)
            write_json(state_path, empty_state())
        state = read_state(state_path)
        if skip_processed and target.isoformat() in state["processed_dates"]:
            return

        for page in self.client.get_paginator("list_objects_v2").paginate(
            Bucket=self.bucket, Prefix=self.prefix
        ):
            for entry in page.get("Contents", []):
                key = entry["Key"]
                name = PurePosixPath(key).name
                if stream_for(name, target):
                    folder = directory / hashlib.sha256(key.encode()).hexdigest()
                    folder.mkdir(parents=True, exist_ok=True)
                    self.client.download_file(self.bucket, key, str(folder / name))

    def upload(self, path):
        if not path.is_file():
            raise FileNotFoundError(path)
        read_state(path)
        self.client.upload_file(str(path), self.bucket, self.state_key,
                                ExtraArgs={"ContentType": "application/json"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", type=day)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--state-path", type=Path, required=True)
    parser.add_argument("--upload-state", action="store_true")
    args = parser.parse_args()
    if args.upload_state:
        R2().upload(args.state_path)
    else:
        if args.date is None or args.out_dir is None:
            parser.error("--date and --out-dir are required for downloads")
        args.state_path.parent.mkdir(parents=True, exist_ok=True)
        args.out_dir.mkdir(parents=True, exist_ok=True)
        R2().fetch(args.date, args.out_dir, args.state_path)


if __name__ == "__main__":
    main()
