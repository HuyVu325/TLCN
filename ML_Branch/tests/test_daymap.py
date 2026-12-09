from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from src.daymap import DayMapError, load_day_map


def _raw(tmp_path: Path) -> Path:
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "Monday.csv").write_text("a\n1\n", encoding="utf-8")
    (raw / "Tuesday.csv").write_text("a\n1\n", encoding="utf-8")
    return raw


def _write_map(tmp_path: Path, data) -> Path:
    path = tmp_path / "day_map.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def test_load_direct_mapping_and_lists(tmp_path):
    raw = _raw(tmp_path)
    path = _write_map(tmp_path, {"monday": ["Monday.csv"], "tue": "Tuesday.csv"})
    day_map = load_day_map(path, raw)
    assert day_map.files_for("monday") == ((raw / "Monday.csv").resolve(),)
    assert day_map.files_for("TUESDAY") == ((raw / "Tuesday.csv").resolve(),)
    assert len(day_map.all_files()) == 2
    assert day_map.relative_path(day_map.files_for("monday")[0]) == "Monday.csv"


def test_load_wrapped_days_mapping(tmp_path):
    raw = _raw(tmp_path)
    path = _write_map(
        tmp_path,
        {"days": {"monday": {"files": ["Monday.csv"]}}, "notes": "x"},
    )
    day_map = load_day_map(path, raw)
    assert len(day_map.files_for("monday")) == 1


def test_empty_lists_are_allowed(tmp_path):
    raw = _raw(tmp_path)
    path = _write_map(tmp_path, {"days": {"monday": []}})
    day_map = load_day_map(path, raw)
    assert day_map.files_for("monday") == ()
    assert day_map.all_files() == ()


def test_missing_file_raises(tmp_path):
    raw = _raw(tmp_path)
    path = _write_map(tmp_path, {"monday": ["Nope.csv"]})
    with pytest.raises(DayMapError, match="do not exist"):
        load_day_map(path, raw)


def test_missing_file_can_be_allowed(tmp_path):
    raw = _raw(tmp_path)
    path = _write_map(tmp_path, {"monday": ["Nope.csv"]})
    day_map = load_day_map(path, raw, require_exists=False)
    assert day_map.files_for("monday")[0].name == "Nope.csv"


def test_duplicate_file_across_days_raises(tmp_path):
    raw = _raw(tmp_path)
    path = _write_map(
        tmp_path, {"monday": ["Monday.csv"], "tuesday": ["Monday.csv"]}
    )
    with pytest.raises(DayMapError, match="assigned to both"):
        load_day_map(path, raw)


def test_duplicate_file_same_day_raises(tmp_path):
    raw = _raw(tmp_path)
    path = _write_map(tmp_path, {"monday": ["Monday.csv", "Monday.csv"]})
    with pytest.raises(DayMapError, match="listed twice"):
        load_day_map(path, raw)


@pytest.mark.parametrize("name", ["../Monday.csv", "/etc/passwd.csv", "C:\\x.csv"])
def test_absolute_and_traversal_paths_rejected(tmp_path, name):
    raw = _raw(tmp_path)
    path = _write_map(tmp_path, {"monday": [name]})
    with pytest.raises(DayMapError, match="relative to raw_dir|outside raw_dir"):
        load_day_map(path, raw, require_exists=False)


def test_non_csv_rejected(tmp_path):
    raw = _raw(tmp_path)
    (raw / "Monday.pcap").write_bytes(b"x")
    path = _write_map(tmp_path, {"monday": ["Monday.pcap"]})
    with pytest.raises(DayMapError, match="\\.csv"):
        load_day_map(path, raw, require_exists=False)


def test_unknown_day_rejected(tmp_path):
    raw = _raw(tmp_path)
    path = _write_map(tmp_path, {"saturday": ["Monday.csv"]})
    with pytest.raises(DayMapError, match="unsupported day"):
        load_day_map(path, raw)


def test_same_day_via_alias_is_rejected(tmp_path):
    raw = _raw(tmp_path)
    path = _write_map(
        tmp_path, {"monday": ["Monday.csv"], "mon": ["Tuesday.csv"]}
    )
    with pytest.raises(DayMapError, match="listed more than once"):
        load_day_map(path, raw)
