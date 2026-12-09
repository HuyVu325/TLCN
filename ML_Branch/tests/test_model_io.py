from __future__ import annotations

import math
from pathlib import Path

import joblib
import pytest
from sklearn.ensemble import IsolationForest

from src.features import FlowPreprocessor, PreprocessorSettings
from src.model_io import (
    ModelArtifactError,
    ModelBundle,
    load_model_bundle,
    save_model_bundle,
)
from src.schema import CANONICAL_FEATURES
from src.synthetic import synthetic_flows


def _bundle() -> ModelBundle:
    frame = synthetic_flows(120, seed=31, labels={"BENIGN": 120}, day="monday")
    preprocessor = FlowPreprocessor.fit(frame[list(CANONICAL_FEATURES)], PreprocessorSettings())
    X = preprocessor.transform(frame[list(CANONICAL_FEATURES)])
    model = IsolationForest(
        n_estimators=20, max_samples=64, random_state=42, contamination="auto"
    ).fit(X)
    return ModelBundle(
        model=model,
        preprocessor=preprocessor,
        threshold=0.5,
        percentile=99.0,
        model_version="test-version",
        train_mode="A",
        feature_columns=CANONICAL_FEATURES,
    )


def test_model_bundle_roundtrip(tmp_path: Path):
    bundle = _bundle()
    path = save_model_bundle(tmp_path / "model.joblib", bundle)
    loaded = load_model_bundle(path)
    assert loaded.model_version == "test-version"
    assert loaded.threshold == 0.5
    assert loaded.preprocessor.to_dict() == bundle.preprocessor.to_dict()
    assert loaded.feature_columns == CANONICAL_FEATURES


def test_model_bundle_rejects_bad_feature_order(tmp_path: Path):
    bundle = _bundle()
    bundle.feature_columns = tuple(reversed(CANONICAL_FEATURES))
    with pytest.raises(ModelArtifactError, match="feature list"):
        save_model_bundle(tmp_path / "bad.joblib", bundle)


def test_model_bundle_rejects_nonfinite_threshold(tmp_path: Path):
    bundle = _bundle()
    bundle.threshold = math.nan
    with pytest.raises(ModelArtifactError, match="threshold"):
        save_model_bundle(tmp_path / "bad.joblib", bundle)


def test_load_rejects_unknown_schema(tmp_path: Path):
    path = tmp_path / "bad.joblib"
    joblib.dump({"schema_version": 999}, path)
    with pytest.raises(ModelArtifactError, match="schema_version"):
        load_model_bundle(path)
