"""Persistence for the trained Isolation Forest + shared preprocessor.

``models/model.joblib`` is a dict (not a bare sklearn object) so the fitted
median-imputation values and the exact feature order travel with the model.
``models/metadata.json`` is the human/audit record and is written by
``train.py``.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

from src.features import FlowPreprocessor
from src.schema import valid_model_feature_columns

MODEL_ARTIFACT_SCHEMA_VERSION = 1


class ModelArtifactError(ValueError):
    """The model artifact is missing, corrupt or incompatible."""


@dataclass
class ModelBundle:
    model: Any
    preprocessor: FlowPreprocessor
    threshold: float
    percentile: float
    model_version: str
    train_mode: str
    feature_columns: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": MODEL_ARTIFACT_SCHEMA_VERSION,
            "model": self.model,
            "preprocessor": self.preprocessor.to_dict(),
            "threshold": float(self.threshold),
            "percentile": float(self.percentile),
            "model_version": self.model_version,
            "train_mode": self.train_mode,
            "feature_columns": list(self.feature_columns),
        }


def _validate_bundle(bundle: ModelBundle) -> None:
    if not hasattr(bundle.model, "score_samples"):
        raise ModelArtifactError("Model bundle does not contain a score_samples model")
    if not math.isfinite(float(bundle.threshold)):
        raise ModelArtifactError("Model bundle threshold is not finite")
    if not 0.0 < float(bundle.percentile) < 100.0:
        raise ModelArtifactError("Model bundle percentile is outside (0, 100)")
    if str(bundle.train_mode).upper() not in {"A", "B"}:
        raise ModelArtifactError(f"Unknown train_mode {bundle.train_mode!r}")
    if not str(bundle.model_version).strip():
        raise ModelArtifactError("Model bundle model_version is empty")
    if not valid_model_feature_columns(bundle.feature_columns):
        raise ModelArtifactError(
            "Model bundle feature list is neither the canonical 76-feature "
            "schema nor the canonical+context schema"
        )
    bundle.preprocessor.check_feature_columns(bundle.feature_columns)
    if bundle.preprocessor.feature_columns != bundle.feature_columns:
        raise ModelArtifactError(
            "Preprocessor feature order does not match the model bundle"
        )


def save_model_bundle(path: str | Path, bundle: ModelBundle) -> Path:
    _validate_bundle(bundle)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    try:
        joblib.dump(bundle.to_dict(), temporary)
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink(missing_ok=True)
    return destination


def load_model_bundle(path: str | Path) -> ModelBundle:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Model artifact not found: {p}")
    try:
        data = joblib.load(p)
    except Exception as exc:
        raise ModelArtifactError(f"Cannot load model artifact {p}: {exc}") from exc
    if not isinstance(data, dict):
        raise ModelArtifactError("Model artifact must be a dict")
    version = data.get("schema_version")
    if version != MODEL_ARTIFACT_SCHEMA_VERSION:
        raise ModelArtifactError(
            f"Unsupported model artifact schema_version {version!r}; "
            f"expected {MODEL_ARTIFACT_SCHEMA_VERSION}"
        )
    try:
        preprocessor = FlowPreprocessor.from_dict(data["preprocessor"])
        bundle = ModelBundle(
            model=data["model"],
            preprocessor=preprocessor,
            threshold=float(data["threshold"]),
            percentile=float(data["percentile"]),
            model_version=str(data["model_version"]),
            train_mode=str(data["train_mode"]),
            feature_columns=tuple(data["feature_columns"]),
        )
    except KeyError as exc:
        raise ModelArtifactError(
            f"Model artifact is missing key {exc.args[0]!r}"
        ) from exc
    except (TypeError, ValueError) as exc:
        raise ModelArtifactError(f"Invalid model artifact: {exc}") from exc
    _validate_bundle(bundle)
    return bundle
