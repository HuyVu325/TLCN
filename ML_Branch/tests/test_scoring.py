from __future__ import annotations

import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import IsolationForest

from src.scoring import (
    ScoringError,
    anomaly_scores,
    is_anomaly,
    score_stats,
    threshold_at_percentile,
)


def _fitted_model():
    rng = np.random.default_rng(42)
    normal = rng.normal(0.0, 1.0, size=(400, 4))
    outliers = rng.normal(8.0, 1.0, size=(20, 4))
    model = IsolationForest(
        n_estimators=60,
        max_samples=128,
        random_state=42,
        contamination="auto",
    ).fit(normal)
    X = np.vstack([normal, outliers])
    return model, X, len(normal)


def test_anomaly_score_is_negative_score_samples():
    model, X, _ = _fitted_model()
    scores = anomaly_scores(model, X)
    assert np.allclose(scores, -model.score_samples(X))
    assert scores.shape == (len(X),)


def test_higher_score_means_more_abnormal():
    model, X, n_normal = _fitted_model()
    scores = anomaly_scores(model, X)
    assert scores[n_normal:].mean() > scores[:n_normal].mean()


def test_threshold_is_exact_percentile():
    scores = np.array([0.0, 1.0, 2.0, 3.0, 4.0])
    threshold = threshold_at_percentile(scores, 80.0)
    assert threshold == pytest.approx(float(np.percentile(scores, 80.0)))


def test_is_anomaly_is_strictly_greater_than_threshold():
    threshold = 2.5
    mask = is_anomaly(np.array([2.4, 2.5, 2.500001, 3.0]), threshold)
    assert mask.tolist() == [False, False, True, True]


def test_score_stats_and_empty_inputs():
    stats = score_stats(np.array([0.0, 1.0, 2.0]))
    assert stats["count"] == 3
    assert stats["min"] == 0.0
    assert stats["max"] == 2.0
    assert stats["median"] == 1.0
    with pytest.raises(ScoringError):
        score_stats(np.array([]))
    with pytest.raises(ScoringError):
        threshold_at_percentile(np.array([]), 99.0)
    with pytest.raises(ScoringError):
        threshold_at_percentile([1.0], 100.0)
