from __future__ import annotations

from src.audit import audit_model, format_audit
from src.evaluate import evaluate_cicids
from src.schema import CANONICAL_FEATURES, CONTEXT_FEATURES
from src.train import run_training
from tests.helpers import make_project


def test_context_enabled_train_evaluate_audit(tmp_path):
    config, _raw, _day_map, _manifest = make_project(
        tmp_path, benign_per_day=120, context_enabled=True
    )
    result = run_training(config)
    metadata = result.metadata
    assert metadata["context"]["enabled"] is True
    assert metadata["feature_count"] == 96
    assert metadata["context_feature_count"] == 20
    assert metadata["feature_columns"] == list(CANONICAL_FEATURES + CONTEXT_FEATURES)
    assert set(metadata["preprocessing"]["medians"]) == set(
        CANONICAL_FEATURES + CONTEXT_FEATURES
    )

    evaluation = evaluate_cicids(config)
    assert evaluation["data"]["n_flows"] > 0
    assert evaluation["per_attack_category"]

    checks = audit_model(config)
    assert all(check.ok for check in checks), format_audit(checks)
