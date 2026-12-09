from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

from src.flow_extractor import ExtractorError, extract_once, load_state
from src.synthetic import synthetic_flows, write_runtime_style_csv
from tests.helpers import make_project

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FAKE_CFM = PROJECT_ROOT / "tests" / "fake_cfm.py"


def _project(tmp_path: Path, *, with_command: bool = True):
    template_csv = tmp_path / "template.csv"
    write_runtime_style_csv(
        synthetic_flows(3, seed=81, labels={"BENIGN": 3}), template_csv
    )
    command = None
    if with_command:
        command = (
            f'"{Path(sys.executable).as_posix()}" "{FAKE_CFM.as_posix()}" '
            f'--input "{{pcap}}" --output "{{output_dir}}" '
            f'--template "{template_csv.as_posix()}"'
        )
    config, _raw, _day_map, _manifest = make_project(
        tmp_path, benign_per_day=40, extractor_command=command
    )
    return config


def _pcap(config, name: str, mtime: float) -> Path:
    path = config.resolve_path("paths.runtime_pcap_dir") / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"fake pcap")
    os.utime(path, (mtime, mtime))
    return path


def test_newest_pcap_is_skipped_and_state_prevents_reprocessing(tmp_path):
    config = _project(tmp_path)
    now = time.time()
    a = _pcap(config, "a.pcap", now - 3000)
    b = _pcap(config, "b.pcap", now - 2000)  # newest -> skipped
    results = extract_once(config)
    assert [result["pcap"] for result in results] == ["a.pcap"]
    assert results[0]["status"] == "success"
    assert results[0]["cfm_ms"] >= 0
    outputs = list(config.resolve_path("paths.runtime_flows_dir").glob("a__*.csv"))
    assert outputs
    state = load_state(config)
    assert state["files"]["a.pcap"]["status"] == "success"

    assert extract_once(config) == []

    c = _pcap(config, "c.pcap", now - 1000)  # new newest; b is now closed
    results = extract_once(config)
    assert [result["pcap"] for result in results] == ["b.pcap"]

    results = extract_once(config, include_newest=True)
    assert [result["pcap"] for result in results] == ["c.pcap"]
    assert c.exists()


def test_extractor_failure_does_not_stop_other_pcaps(tmp_path):
    config = _project(tmp_path)
    now = time.time()
    _pcap(config, "bad.pcap", now - 3000)
    _pcap(config, "good.pcap", now - 2000)
    _pcap(config, "newest.pcap", now - 1000)
    results = extract_once(config)
    statuses = {result["pcap"]: result["status"] for result in results}
    assert statuses["bad.pcap"] == "failed"
    assert statuses["good.pcap"] == "success"
    state = load_state(config)
    assert state["files"]["bad.pcap"]["status"] == "failed"


def test_missing_command_is_a_clear_error(tmp_path):
    config = _project(tmp_path, with_command=False)
    with pytest.raises(ExtractorError, match="extractor.command is null"):
        extract_once(config)


def test_recently_modified_pcap_is_skipped(tmp_path):
    config = _project(tmp_path)
    now = time.time()
    _pcap(config, "old.pcap", now - 100)
    _pcap(config, "newest.pcap", now - 1)
    # old.pcap is closed but newest is still being written; one pass sees only old.
    results = extract_once(config)
    assert [result["pcap"] for result in results] == ["old.pcap"]
    # A file only newer than the newest is never processed without --include-newest.
    assert "newest.pcap" not in load_state(config)["files"]
