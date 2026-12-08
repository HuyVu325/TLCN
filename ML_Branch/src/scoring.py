"""Score-sign contract shared by training, evaluation and runtime detection.

scikit-learn's ``score_samples`` returns *higher* values for normal samples.
The project uses the opposite convention everywhere:

    anomaly_score = -model.score_samples(X)     # higher = more anomalous
    is_anomaly     = anomaly_score > threshold  # strict comparison

``model.predict()`` and ``contamination`` are never used to decide labels.
"""

from __future__ import annotations

from typing import Any, Sequence

import numpy as np
import pandas as pd


class ScoringError(ValueError):
    """Invalid model output or threshold request."""


def anomaly_scores(model: Any, X: pd.DataFrame | np.ndarray) -> np.ndarray:
    """Return ``-score_samples(X)`` as a finite 1-D float array."""
    if not hasattr(model, "score_samples"):
        raise ScoringError("Model does not implement score_samples()")
    raw = np.asarray(model.score_samples(X), dtype="float64")
    if raw.ndim != 1:
        raise ScoringError(f"score_samples returned shape {raw.shape}, expected 1-D")
    if not np.isfinite(raw).all():
        raise ScoringError("score_samples returned non-finite values")
    return -raw


def threshold_at_percentile(
    scores: Sequence[float] | np.ndarray,
    percentile: float,
) -> float:
    """Threshold = the ``percentile``-th percentile of benign validation scores."""
    if isinstance(percentile, bool) or not 0.0 < float(percentile) < 100.0:
        raise ScoringError("percentile must be strictly between 0 and 100")
    values = np.asarray(scores, dtype="float64").reshape(-1)
    if values.size == 0:
        raise ScoringError("Cannot compute a threshold from an empty score array")
    if not np.isfinite(values).all():
        raise ScoringError("Score array contains non-finite values")
    return float(np.percentile(values, float(percentile)))


def is_anomaly(
    scores: Sequence[float] | np.ndarray,
    threshold: float,
) -> np.ndarray:
    """Strict ``anomaly_score > threshold``; equality is *not* an anomaly."""
    values = np.asarray(scores, dtype="float64").reshape(-1)
    threshold = float(threshold)
    if not np.isfinite(threshold):
        raise ScoringError("threshold must be finite")
    return values > threshold


def score_stats(scores: Sequence[float] | np.ndarray) -> dict[str, float | int]:
    """Distribution summary used in logs and metadata."""
    values = np.asarray(scores, dtype="float64").reshape(-1)
    if values.size == 0:
        raise ScoringError("Cannot compute statistics for an empty score array")
    if not np.isfinite(values).all():
        raise ScoringError("Score array contains non-finite values")
    return {
        "count": int(values.size),
        "mean": float(values.mean()),
        "min": float(values.min()),
        "median": float(np.median(values)),
        "p95": float(np.percentile(values, 95.0)),
        "p99": float(np.percentile(values, 99.0)),
        "max": float(values.max()),
    }
