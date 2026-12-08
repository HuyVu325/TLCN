from __future__ import annotations

import json
from pathlib import Path

from src.audit import audit_model, format_audit
from src.evaluate import evaluate_cicids
from src.train import run_training
from tests.helpers import make_project


def _project(tmp_path: Path):
    config, _raw, _day_map, _manifest = make_project(
        tmp_path, benign_per_day=100
    )
    run_training(config)
    evaluate_cicids(config)
    return config


def test_audit_passes_for_freshly_trained_and_evaluated_model(tmp_path):
    config = _project(tmp_path)
    checks = audit_model(config)
    failed = [check for check in checks if not check.ok]
    assert not failed, format_audit(checks)
    text = format_audit(checks)
    assert "checks passed" in text
    assert "NHẤT QUÁN" in text


def test_audit_detects_tampered_metadata_threshold(tmp_path):
    config = _project(tmp_path)
    metadata_path = config.resolve_path("paths.models_dir") / "metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["threshold"] = metadata["threshold"] + 1.0
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

    checks = audit_model(config)
    failed = [check for check in checks if not check.ok]
    assert failed
    assert any("current threshold" in check.name for check in failed)
