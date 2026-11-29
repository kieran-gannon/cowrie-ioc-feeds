import json
import shutil
from datetime import date
from pathlib import Path

import pytest

from scripts.common import empty_state
from scripts.extract_iocs import extract

TARGET = date(2026, 11, 28)


def emit(directory, stream, target, rows, suffix=""):
    path = directory / f"{stream}-{target}{suffix}.jsonl"
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    return path


@pytest.fixture
def sample(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    for fixture in (Path(__file__).parent / "fixtures").glob("*.jsonl"):
        stream = fixture.name.removesuffix("-sample.jsonl")
        shutil.copyfile(fixture, logs / f"{stream}-{TARGET}.jsonl")
    state = empty_state()
    extract(TARGET, logs, state)
    return logs, state
