from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from src.audit import audit_model, format_audit
from src.evaluate import evaluate_cicids
from src.evaluate_windows import evaluate_windows
from src.model_io import load_model_bundle
from src.train import run_training
from src.window_model import (
    load_window_bundle,
    score_windows,
    window_flags,
)
from tests.helpers import make_project


def _project(tmp_path: Path):
    config, _raw, _day_map, _manifest = make_project(
        tmp_path, benign_per_day=120, context_enabled=True, window_enabled=True
    )
    result = run_training(config)
    return config, result


def test_window_model_trains_and_evaluates(tmp_path):
    config, result = _project(tmp_path)
    metadata = result.metadata
    assert metadata["window_model"]["enabled"] is True
    window_path = config.resolve_path("paths.models_dir") / "window_model.joblib"
    window_meta_path = config.resolve_path("paths.models_dir") / "window_metadata.json"
    assert window_path.is_file()
    assert window_meta_path.is_file()

    window_bundle = load_window_bundle(window_path)
    assert window_bundle.model_version == metadata["window_model"]["model_version"]
    assert window_bundle.volume_percentile == 99.0
    assert window_bundle.service_percentile == 99.5
    assert window_bundle.volume_threshold == metadata["window_model"]["volume_threshold"]
    assert window_bundle.service_threshold == metadata["window_model"]["service_threshold"]

    window_meta = json.loads(window_meta_path.read_text(encoding="utf-8"))
    assert window_meta["data"]["manifest_sha256"]
    assert window_meta["counts"]["windows_train"] > 0

    evaluation = evaluate_windows(config)
    assert evaluation["unit"] == "window"
    assert evaluation["window_seconds"] == 60
    assert evaluation["data"]["windows_total"] > 0
    assert evaluation["overall"]["fpr"] is not None
    assert evaluation["per_attack_category"]
    assert (config.resolve_path("paths.reports_dir") / "evaluation_windows_latest.json").is_file()

    evaluate_cicids(config)
    checks = audit_model(config)
    assert all(check.ok for check in checks), format_audit(checks)


def test_window_documents_have_window_schema(tmp_path):
    config, result = _project(tmp_path)
    bundle = load_window_bundle(
        config.resolve_path("paths.models_dir") / "window_model.joblib"
    )
    windows = pd.DataFrame(
        [
            {
                "src": "10.0.0.1",
                "window_start": pd.Timestamp("2017-07-03T10:00:00Z"),
                "window_end": pd.Timestamp("2017-07-03T10:01:00Z"),
                "dominant_dst_ip": "10.0.0.2",
                "dominant_dst_port": 22,
                "flow_count": 50,
                "ctx_unique_dst_ips_60s": 1,
                "ctx_unique_dst_ports_60s": 1,
            }
        ]
    )
    from src.detect import build_window_documents
    from src.detect import RuntimeContext

    ctx = RuntimeContext(
        config=config,
        bundle=load_model_bundle(config.resolve_path("paths.models_dir") / "model.joblib"),
        metadata=result.metadata,
        extractor_version="test",
        context_settings=__import__(
            "src.context_features", fromlist=["context_settings_from_config"]
        ).context_settings_from_config(config),
        model_features=result.bundle.feature_columns,
        window_bundle=bundle,
    )
    docs = build_window_documents(
        windows,
        volume_scores=[1.0],
        service_scores=[1.0],
        volume_flags=[True],
        service_flags=[False],
        ctx=ctx,
        batch_file="batch.csv",
        detection_time=pd.Timestamp("2017-07-03T11:00:00Z").to_pydatetime(),
        inference_ms=1.0,
    )
    assert len(docs) == 1
    doc = docs[0]
    assert doc["detection_unit"] == "window"
    assert doc["window_seconds"] == 60
    assert doc["detector"] == "isolation_forest_window_volume"
    assert doc["src_ip"] == "10.0.0.1"
    assert doc["dst_ip"] == "10.0.0.2"
    assert doc["dst_port"] == 22
    assert doc["flow_id"].startswith("window:")
    assert len(doc["_id"]) == 64
    assert doc["is_anomaly"] is True
    assert doc["category"] is None
