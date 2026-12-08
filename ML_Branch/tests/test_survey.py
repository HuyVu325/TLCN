from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from src.daymap import DayMap, load_day_map
from src.survey import (
    SurveyError,
    SurveySettings,
    run_self_check,
    survey_dataset,
    survey_file,
    write_survey_report,
)
from src.synthetic import (
    synthetic_flows,
    write_cicids_style_csv,
)


def _write_dataset(tmp_path: Path) -> tuple[Path, Path]:
    raw = tmp_path / "raw"
    raw.mkdir()
    monday = synthetic_flows(40, seed=21, labels={"BENIGN": 40}, day="monday")
    write_cicids_style_csv(monday, raw / "Monday-synthetic.csv")
    tuesday = synthetic_flows(
        38,
        seed=22,
        labels={"BENIGN": 30, "DoS Hulk": 5, "Attempted": 3},
        day="tuesday",
    )
    write_cicids_style_csv(tuesday, raw / "Tuesday-synthetic.csv")
    map_path = tmp_path / "day_map.yaml"
    map_path.write_text(
        yaml.safe_dump(
            {
                "days": {
                    "monday": ["Monday-synthetic.csv"],
                    "tuesday": ["Tuesday-synthetic.csv"],
                }
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    return raw, map_path


def test_survey_lists_columns_labels_and_rows(tmp_path):
    raw, map_path = _write_dataset(tmp_path)
    day_map = load_day_map(map_path, raw)
    result = survey_dataset(day_map, SurveySettings(sample_rows=2))

    assert result["totals"]["files"] == 2
    assert result["totals"]["n_rows"] == 78
    assert result["totals"]["labels"]["BENIGN"] == 70
    assert result["totals"]["labels"]["Attempted"] == 3
    assert result["schema_ready_for_training"] is True
    assert result["schema_ready_for_runtime"] is True

    monday = next(e for e in result["files"] if e["day"] == "monday")
    assert monday["n_rows"] == 40
    assert monday["label_counts"] == {"BENIGN": 40}
    assert len(monday["sample_rows"]) == 2
    assert " Flow ID" in monday["columns_raw"]
    assert monday["column_analysis"]["missing_features"] == []
    assert monday["timestamp"]["weekdays"] == {"monday": 40}


def test_survey_shows_ambiguous_label(tmp_path):
    raw, map_path = _write_dataset(tmp_path)
    day_map = load_day_map(map_path, raw)
    result = survey_dataset(day_map, SurveySettings())
    tuesday = next(e for e in result["files"] if e["day"] == "tuesday")
    assert tuesday["label_counts"]["Attempted"] == 3
    assert tuesday["label_counts"]["DoS Hulk"] == 5


def test_survey_missing_file_with_allow_missing(tmp_path):
    raw, map_path = _write_dataset(tmp_path)
    (raw / "Nope.csv").unlink(missing_ok=True)
    map_path.write_text(
        yaml.safe_dump({"days": {"monday": ["Missing.csv"]}}, sort_keys=False),
        encoding="utf-8",
    )
    day_map = load_day_map(map_path, raw, require_exists=False)
    result = survey_dataset(day_map, SurveySettings(), allow_missing=True)
    entry = result["files"][0]
    assert entry["exists"] is False
    assert entry["errors"]
    assert result["errors"]
    assert result["schema_ready_for_training"] is False


def test_survey_missing_file_without_allow_missing_raises(tmp_path):
    raw, map_path = _write_dataset(tmp_path)
    map_path.write_text(
        yaml.safe_dump({"days": {"monday": ["Missing.csv"]}}, sort_keys=False),
        encoding="utf-8",
    )
    day_map = load_day_map(map_path, raw, require_exists=False)
    with pytest.raises(SurveyError, match="does not exist"):
        survey_dataset(day_map, SurveySettings(), allow_missing=False)


def test_survey_empty_file_does_not_crash(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "Monday.csv").write_bytes(b"")
    map_path = tmp_path / "day_map.yaml"
    map_path.write_text(
        yaml.safe_dump({"days": {"monday": ["Monday.csv"]}}, sort_keys=False),
        encoding="utf-8",
    )
    day_map = load_day_map(map_path, raw)
    result = survey_dataset(day_map, SurveySettings())
    entry = result["files"][0]
    assert entry["errors"]
    assert "empty" in entry["errors"][0].lower()
    assert result["schema_ready_for_training"] is False


def test_survey_weekday_mismatch_warning(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    tuesday = synthetic_flows(10, seed=23, labels={"BENIGN": 10}, day="tuesday")
    write_cicids_style_csv(tuesday, raw / "Monday.csv")
    map_path = tmp_path / "day_map.yaml"
    map_path.write_text(
        yaml.safe_dump({"days": {"monday": ["Monday.csv"]}}, sort_keys=False),
        encoding="utf-8",
    )
    day_map = load_day_map(map_path, raw)
    result = survey_dataset(day_map, SurveySettings())
    entry = result["files"][0]
    assert any("weekday" in warning for warning in entry["warnings"])


def test_survey_label_whitespace_variants(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    frame = synthetic_flows(5, seed=24, labels={"BENIGN": 5}, day="monday")
    frame.loc[frame.index[0], "Label"] = "BENIGN "
    write_cicids_style_csv(frame, raw / "Monday.csv")
    map_path = tmp_path / "day_map.yaml"
    map_path.write_text(
        yaml.safe_dump({"days": {"monday": ["Monday.csv"]}}, sort_keys=False),
        encoding="utf-8",
    )
    day_map = load_day_map(map_path, raw)
    result = survey_dataset(day_map, SurveySettings())
    entry = result["files"][0]
    assert entry["label_counts"] == {"BENIGN": 5}
    assert entry["label_whitespace_variants"] == {"BENIGN ": 1}


def test_survey_json_report_roundtrip(tmp_path):
    raw, map_path = _write_dataset(tmp_path)
    day_map = load_day_map(map_path, raw)
    result = survey_dataset(day_map, SurveySettings(), config_hash="abc123")
    output = write_survey_report(result, tmp_path / "reports" / "survey.json")
    loaded = json.loads(output.read_text(encoding="utf-8"))
    assert loaded["config_hash"] == "abc123"
    assert loaded["totals"]["n_rows"] == 78
    assert loaded["files"][0]["columns_raw"]


def test_no_files_warns_and_is_not_ready(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    map_path = tmp_path / "day_map.yaml"
    map_path.write_text(yaml.safe_dump({"days": {}}), encoding="utf-8")
    day_map = load_day_map(map_path, raw)
    result = survey_dataset(day_map, SurveySettings())
    assert result["files"] == []
    assert result["schema_ready_for_training"] is False
    assert any("no files" in warning.lower() for warning in result["warnings"])


def test_self_check_passes():
    result = run_self_check()
    assert result["schema_ready_for_training"] is True
    assert result["totals"]["files"] == 2
    assert result["totals"]["labels"]["Attempted"] == 5
