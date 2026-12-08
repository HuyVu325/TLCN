from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from src.evaluate import binary_metrics, evaluate_cicids
from src.model_io import load_model_bundle
from src.train import run_training
from tests.helpers import make_project


def _project(tmp_path: Path):
    config, _raw, _day_map, _manifest = make_project(
        tmp_path, benign_per_day=100
    )
    run_training(config)
    report = tmp_path / "REPORT_NOTES.md"
    report.write_text(
        "# Notes\n\n<!-- AUTO:CICIDS_START -->\nPLACEHOLDER_OLD\n"
        "<!-- AUTO:CICIDS_END -->\n"
        "<!-- AUTO:TESTBED_START -->\nPLACEHOLDER_OLD\n"
        "<!-- AUTO:TESTBED_END -->\n",
        encoding="utf-8",
    )
    return config


def test_binary_metrics_counts_and_rates():
    metrics = binary_metrics(
        np.array([True, True, False, False, False]),
        np.array([True, False, True, False, False]),
    )
    assert metrics["tp"] == 1
    assert metrics["fn"] == 1
    assert metrics["fp"] == 1
    assert metrics["tn"] == 2
    assert metrics["precision"] == pytest.approx(0.5)
    assert metrics["recall"] == pytest.approx(0.5)
    assert metrics["fpr"] == pytest.approx(1 / 3)


def test_evaluate_cicids_creates_metrics_plots_and_report(tmp_path):
    config = _project(tmp_path)
    before_threshold = load_model_bundle(
        config.resolve_path("paths.models_dir") / "model.joblib"
    ).threshold
    result = evaluate_cicids(config)
    after_threshold = load_model_bundle(
        config.resolve_path("paths.models_dir") / "model.joblib"
    ).threshold
    assert after_threshold == pytest.approx(before_threshold)

    assert result["dataset"] == "cicids"
    assert result["percentile"] == 99.0
    assert result["data"]["n_flows"] > 0
    assert result["overall"]["attack_flows"] > 0
    assert set(result["per_day_fpr"]) == {
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
    }
    assert result["monday_validation"]["flows"] > 0
    assert result["per_attack_category"]
    assert "DoS" in result["per_attack_category"]
    assert "PortScan" in result["per_attack_category"]
    assert result["auc"]["overall"]["roc_auc"] is not None
    assert result["sensitivity"]["configured_p"] == 99.0
    assert set(result["sensitivity"]["p_values"]) >= {90.0, 95.0, 99.0}

    reports = config.resolve_path("paths.reports_dir")
    assert (reports / "fpr_recall_curve.csv").is_file()
    assert (reports / "fpr_recall_curve.png").is_file()
    latest = reports / "evaluation_cicids_latest.json"
    assert latest.is_file()
    loaded = json.loads(latest.read_text(encoding="utf-8"))
    assert loaded["config_hash"] == config.hash()
    assert Path(result["report_path"]).is_file()

    notes = (config.root / "REPORT_NOTES.md").read_text(encoding="utf-8")
    assert "CICIDS" in notes
    assert "PLACEHOLDER_OLD" not in notes.split("<!-- AUTO:CICIDS_START -->")[1].split(
        "<!-- AUTO:CICIDS_END -->"
    )[0]
