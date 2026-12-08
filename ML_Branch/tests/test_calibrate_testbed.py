from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.calibrate import calibrate_threshold, split_testbed_benign
from src.evaluate_testbed import TestbedEvaluationError as EvalTestbedError
from src.evaluate_testbed import evaluate_testbed
from src.features import read_flow_csv
from src.model_io import load_model_bundle
from src.schema import CANONICAL_FEATURES
from src.synthetic import synthetic_flows, write_runtime_style_csv
from src.train import run_training
from tests.helpers import make_project


def _project(tmp_path: Path, *, context_enabled: bool = False):
    config, _raw, _day_map, _manifest = make_project(
        tmp_path, benign_per_day=100, context_enabled=context_enabled
    )
    run_training(config)
    return config


def _set_times(frame: pd.DataFrame, start: pd.Timestamp, step_seconds: int = 1):
    frame = frame.copy()
    frame["Timestamp"] = [
        (start + pd.Timedelta(seconds=index * step_seconds)).strftime(
            "%d/%m/%Y %H:%M:%S"
        )
        for index in range(len(frame))
    ]
    return frame


def _testbed_data(config):
    benign = synthetic_flows(200, seed=401, labels={"BENIGN": 200}, day="monday")
    benign = _set_times(benign, pd.Timestamp("2017-07-03 10:00:00"))
    benign_path = config.resolve_path("paths.testbed_raw_dir") / "benign.csv"
    write_runtime_style_csv(benign, benign_path)
    split = split_testbed_benign(config, benign_path)
    cutoff = pd.Timestamp(split["cutoff_utc"])

    attack = synthetic_flows(10, seed=402, labels={"PortScan": 10}, day="monday")
    attack = _set_times(attack, pd.Timestamp("2017-07-03 10:02:35"))
    attack["Flow Duration"] = 1_000_000
    attack["Src IP"] = "203.0.113.10"
    attack["Dst IP"] = "10.0.0.20"
    attack["Src Port"] = 40000
    attack["Dst Port"] = 80

    full = pd.concat([benign, attack], ignore_index=True)
    flows_path = config.resolve_path("paths.testbed_flows")
    write_runtime_style_csv(full, flows_path)

    ground_truth = config.resolve_path("paths.testbed_ground_truth")
    ground_truth.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(
        [
            {
                "start_time": "03/07/2017 10:02:30",
                "end_time": "03/07/2017 10:03:00",
                "attack_type": "PortScan",
                "attacker_ip": "203.0.113.10",
                "target_ip": "10.0.0.20",
            }
        ]
    ).to_csv(ground_truth, index=False)
    return benign, benign_path, split, cutoff


def test_split_testbed_benign_is_chronological_and_does_not_overlap(tmp_path):
    config = _project(tmp_path)
    benign, benign_path, split, cutoff = _testbed_data(config)
    calibration = split["calibration"]
    held_out = split["held_out"]
    assert split["overlap"] is False
    assert calibration["rows"] + held_out["rows"] == 200
    assert pd.Timestamp(calibration["end_utc"]) < pd.Timestamp(
        held_out["start_utc"]
    )
    assert Path(config.root / calibration["file"]).is_file()
    assert Path(config.root / held_out["file"]).is_file()
    assert cutoff == pd.Timestamp(held_out["start_utc"])


def test_calibrate_threshold_updates_metadata_and_model(tmp_path):
    config = _project(tmp_path)
    _benign, _path, split, _cutoff = _testbed_data(config)
    calibrate_path = config.resolve_path("paths.testbed_calibrate_flows")
    bundle = load_model_bundle(config.resolve_path("paths.models_dir") / "model.joblib")
    frame = read_flow_csv(calibrate_path, require_metadata=True)
    X = bundle.preprocessor.transform(frame[list(CANONICAL_FEATURES)])
    old_scores = bundle.model.score_samples(X)
    expected = float(
        np.percentile(-old_scores, float(config.get("threshold.percentile")))
    )
    old_threshold = bundle.threshold
    model_version = bundle.model_version

    result = calibrate_threshold(config)
    assert result["previous_threshold"] == pytest.approx(old_threshold)
    assert result["new_threshold"] == pytest.approx(expected)
    assert result["model_version"] == model_version

    reloaded = load_model_bundle(config.resolve_path("paths.models_dir") / "model.joblib")
    assert reloaded.threshold == pytest.approx(expected)
    assert np.allclose(reloaded.model.score_samples(X), old_scores)

    metadata = json.loads(
        (config.resolve_path("paths.models_dir") / "metadata.json").read_text(
            encoding="utf-8"
        )
    )
    assert metadata["threshold"] == pytest.approx(expected)
    assert metadata["threshold_history"][-1]["previous_threshold"] == pytest.approx(
        old_threshold
    )
    assert metadata["threshold_history"][-1]["new_threshold"] == pytest.approx(expected)
    assert metadata["model_version"] == model_version


def test_testbed_evaluation_excludes_calibrate_and_ambiguous_flows(tmp_path):
    config = _project(tmp_path)
    _benign, _benign_path, split, cutoff = _testbed_data(config)
    calibrate_threshold(config)
    result = evaluate_testbed(config)
    assert result["overall"]["attack_flows"] == 10
    assert result["per_attack_category"]["PortScan"]["flows"] == 10
    assert result["labeling"]["calibrate_flows_excluded"] == split["calibration"]["rows"]
    assert result["heldout_benign"]["flows"] > 0
    assert 0.0 <= result["heldout_benign"]["fpr"] <= 1.0
    assert result["split"]["cutoff_utc"] == split["cutoff_utc"]
    assert Path(result["report_path"]).is_file()
    latest = config.resolve_path("paths.reports_dir") / "evaluation_testbed_latest.json"
    assert latest.is_file()


def test_testbed_evaluation_requires_files(tmp_path):
    config = _project(tmp_path)
    with pytest.raises(EvalTestbedError):
        evaluate_testbed(config)


def test_context_enabled_calibration_and_testbed_evaluation(tmp_path):
    config = _project(tmp_path, context_enabled=True)
    _testbed_data(config)
    calibrated = calibrate_threshold(config)
    assert calibrated["calibration_rows"] > 0
    result = evaluate_testbed(config)
    assert result["heldout_benign"]["flows"] > 0
    assert result["per_attack_category"]["PortScan"]["flows"] == 10
