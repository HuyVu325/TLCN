"""Window-level behavioural detector for DoS / PortScan / BruteForce.

The flow-level model remains the baseline.  This second branch groups flows by
source IP in the same tumbling window (default 60 s) and scores two Isolation
Forests:

* **volume** — flow rate, bytes/packets/duration, SYN/RST/short-flow ratios;
* **service** — service-port counts/ratios (21/22/23/3389), unique destination
  ports, flow count and failed-connection ratios.

A window is anomalous when either model exceeds its validation-calibrated
threshold.  This is the unit that detects port scans and password brute force
far better than individual flows.  The detector is trained only on Monday
benign windows; windows are split by time into train/validation and the
threshold is percentile(P) of validation benign windows.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import math
import os
import platform
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest

from src.config import Config
from src.context_features import (
    ContextSettings,
    compute_context_features,
    context_settings_from_config,
)
from src.features import parse_timestamp_column, timestamp_settings_from_config
from src.reporting import utc_now_iso
from src.schema import CONTEXT_FEATURES, SERVICE_RATIO_FEATURES, WINDOW_CONTEXT_FEATURES
from src.scoring import anomaly_scores, is_anomaly, score_stats, threshold_at_percentile
from src.splitting import time_split

logger = logging.getLogger("window_model")

WINDOW_ARTIFACT_SCHEMA_VERSION = 1

WINDOW_VOLUME_FEATURES: tuple[str, ...] = tuple(
    feature for feature in CONTEXT_FEATURES if "port_" not in feature
)

_SERVICE_EXTRA = (
    "ctx_flow_count_60s",
    "ctx_unique_dst_ports_60s",
    "ctx_flow_rate_60s",
    "ctx_syn_count_60s",
    "ctx_rst_ratio_60s",
)
WINDOW_SERVICE_FEATURES: tuple[str, ...] = tuple(
    feature
    for feature in WINDOW_CONTEXT_FEATURES
    if feature in set(SERVICE_RATIO_FEATURES)
    | {c for c in CONTEXT_FEATURES if "port_" in c}
    | {c for c in CONTEXT_FEATURES if c.endswith("_ratio_60s")}
    | set(_SERVICE_EXTRA)
)


class WindowModelError(ValueError):
    """Window model training/loading/scoring failed."""


@dataclass(frozen=True)
class WindowSettings:
    enabled: bool = False
    volume_percentile: float = 99.0
    service_percentile: float = 99.5
    n_estimators: int = 300
    max_samples: Any = 4096
    random_state: int = 42
    n_jobs: int = -1

    def validate(self) -> None:
        if not 0.0 < float(self.volume_percentile) < 100.0:
            raise WindowModelError("window_model.volume_percentile must be in (0,100)")
        if not 0.0 < float(self.service_percentile) < 100.0:
            raise WindowModelError("window_model.service_percentile must be in (0,100)")
        if self.n_estimators < 1:
            raise WindowModelError("window_model.n_estimators must be >= 1")
        if self.max_samples != "auto":
            if isinstance(self.max_samples, bool) or not isinstance(self.max_samples, int):
                raise WindowModelError(
                    "window_model.max_samples must be int or 'auto'"
                )
            if self.max_samples < 1:
                raise WindowModelError("window_model.max_samples must be >= 1")
        if self.n_jobs == 0:
            raise WindowModelError("window_model.n_jobs must not be 0")


def window_settings_from_config(config: Config) -> WindowSettings:
    settings = WindowSettings(
        enabled=bool(config.get("window_model.enabled", False)),
        volume_percentile=float(config.get("window_model.volume_percentile", 99.0)),
        service_percentile=float(config.get("window_model.service_percentile", 99.5)),
        n_estimators=int(config.get("window_model.n_estimators", 300)),
        max_samples=config.get("window_model.max_samples", 4096),
        random_state=int(config.get("window_model.random_state", 42)),
        n_jobs=int(config.get("window_model.n_jobs", -1)),
    )
    settings.validate()
    return settings


@dataclass
class WindowModelBundle:
    volume_model: Any
    service_model: Any
    volume_threshold: float
    service_threshold: float
    volume_percentile: float
    service_percentile: float
    model_version: str
    window_seconds: int
    group_by: str
    train_mode: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": WINDOW_ARTIFACT_SCHEMA_VERSION,
            "volume_model": self.volume_model,
            "service_model": self.service_model,
            "volume_features": list(WINDOW_VOLUME_FEATURES),
            "service_features": list(WINDOW_SERVICE_FEATURES),
            "volume_threshold": float(self.volume_threshold),
            "service_threshold": float(self.service_threshold),
            "volume_percentile": float(self.volume_percentile),
            "service_percentile": float(self.service_percentile),
            "model_version": self.model_version,
            "window_seconds": int(self.window_seconds),
            "group_by": self.group_by,
            "train_mode": self.train_mode,
        }


def save_window_bundle(path: str | Path, bundle: WindowModelBundle) -> Path:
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


def load_window_bundle(path: str | Path) -> WindowModelBundle:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Window model artifact not found: {p}")
    data = joblib.load(p)
    if not isinstance(data, dict):
        raise WindowModelError("Window artifact must be a dict")
    if data.get("schema_version") != WINDOW_ARTIFACT_SCHEMA_VERSION:
        raise WindowModelError("Unsupported window artifact schema_version")
    if list(data.get("volume_features", [])) != list(WINDOW_VOLUME_FEATURES):
        raise WindowModelError("Window artifact volume feature list is incompatible")
    if list(data.get("service_features", [])) != list(WINDOW_SERVICE_FEATURES):
        raise WindowModelError("Window artifact service feature list is incompatible")
    for model_name in ("volume_model", "service_model"):
        if not hasattr(data.get(model_name), "score_samples"):
            raise WindowModelError(f"Window artifact {model_name} is invalid")
    for threshold_name in ("volume_threshold", "service_threshold"):
        if not math.isfinite(float(data.get(threshold_name, float("nan")))):
            raise WindowModelError(f"Window artifact {threshold_name} is not finite")
    return WindowModelBundle(
        volume_model=data["volume_model"],
        service_model=data["service_model"],
        volume_threshold=float(data["volume_threshold"]),
        service_threshold=float(data["service_threshold"]),
        volume_percentile=float(data["volume_percentile"]),
        service_percentile=float(data["service_percentile"]),
        model_version=str(data["model_version"]),
        window_seconds=int(data["window_seconds"]),
        group_by=str(data["group_by"]),
        train_mode=str(data["train_mode"]),
    )


def _mode(series: pd.Series) -> Any:
    values = series.dropna()
    if values.empty:
        return None
    return values.value_counts().index[0]


def build_windows(
    frame: pd.DataFrame,
    timestamps: pd.Series,
    settings: ContextSettings,
    *,
    labels: pd.Series | None = None,
    categories: pd.Series | None = None,
    source: str = "<memory>",
) -> pd.DataFrame:
    """Aggregate flows into one row per (source IP, tumbling window)."""
    if not settings.enabled:
        raise WindowModelError("Context features must be enabled for window model")
    context = compute_context_features(
        frame, timestamps, settings, include_service_ratios=True, source=source
    )
    work = pd.DataFrame(
        {
            "src": frame["Src IP"].astype(str).str.strip(),
            "dst": frame["Dst IP"].astype(str).str.strip(),
            "dst_port": pd.to_numeric(frame["Dst Port"], errors="coerce"),
            "bucket": timestamps.dt.floor(f"{settings.window_seconds}s"),
        },
        index=frame.index,
    )
    for column in context.columns:
        work[column] = context[column]
    if labels is not None:
        work["is_attack"] = labels.astype(bool).to_numpy()
    if categories is not None:
        work["category"] = categories.to_numpy()

    aggregations: dict[str, Any] = {
        column: (column, "first") for column in WINDOW_CONTEXT_FEATURES
    }
    aggregations.update(
        {
            "window_start": ("bucket", "first"),
            "dominant_dst_ip": ("dst", _mode),
            "dominant_dst_port": ("dst_port", _mode),
            "flow_count": ("src", "size"),
        }
    )
    if labels is not None:
        aggregations["is_attack"] = ("is_attack", "max")
    if categories is not None:
        aggregations["categories"] = (
            "category",
            lambda values: tuple(
                sorted({str(v) for v in values if str(v) != "BENIGN"})
            ),
        )
    windows = work.groupby(["src", "bucket"], sort=False).agg(**aggregations)
    windows["window_end"] = windows["window_start"] + pd.to_timedelta(
        settings.window_seconds, unit="s"
    )
    windows = windows.reset_index().sort_values("window_start").reset_index(drop=True)
    return windows


def train_window_model(
    config: Config,
    benign_frame: pd.DataFrame,
    *,
    files: Sequence[Mapping[str, Any]],
    manifest_path: Path,
    manifest_sha256: str,
    train_mode: str,
    source: str = "Monday benign windows",
) -> dict[str, Any]:
    settings = window_settings_from_config(config)
    if not settings.enabled:
        return {"enabled": False}
    context_settings = context_settings_from_config(config)
    if not context_settings.enabled:
        raise WindowModelError(
            "context.enabled must be true when window_model.enabled is true"
        )
    timestamps = parse_timestamp_column(
        benign_frame,
        settings=timestamp_settings_from_config(config),
        source=source,
    )
    windows = build_windows(
        benign_frame, timestamps, context_settings, source=source
    )
    if len(windows) < 10:
        raise WindowModelError("Not enough benign windows to train window model")
    fraction = float(config.get("split.validation_fraction"))
    split = time_split(
        windows["window_start"].reset_index(drop=True),
        fraction,
        source="window model",
    )
    train_windows = windows.loc[split.train_mask].reset_index(drop=True)
    validation_windows = windows.loc[split.validation_mask].reset_index(drop=True)
    if train_windows.empty or validation_windows.empty:
        raise WindowModelError("Window train/validation split is empty")

    model_version = (
        f"win-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-"
        f"{config.hash()[:8]}"
    )

    def fit_one(features: tuple[str, ...], percentile: float):
        model = IsolationForest(
            n_estimators=settings.n_estimators,
            max_samples=settings.max_samples,
            random_state=settings.random_state,
            n_jobs=settings.n_jobs,
            contamination="auto",
            verbose=0,
        ).fit(train_windows.loc[:, list(features)].fillna(0.0))
        validation_scores = anomaly_scores(
            model, validation_windows.loc[:, list(features)].fillna(0.0)
        )
        threshold = threshold_at_percentile(validation_scores, percentile)
        return model, threshold, validation_scores

    volume_model, volume_threshold, volume_val = fit_one(
        WINDOW_VOLUME_FEATURES, settings.volume_percentile
    )
    service_model, service_threshold, service_val = fit_one(
        WINDOW_SERVICE_FEATURES, settings.service_percentile
    )
    bundle = WindowModelBundle(
        volume_model=volume_model,
        service_model=service_model,
        volume_threshold=volume_threshold,
        service_threshold=service_threshold,
        volume_percentile=settings.volume_percentile,
        service_percentile=settings.service_percentile,
        model_version=model_version,
        window_seconds=context_settings.window_seconds,
        group_by=context_settings.group_by,
        train_mode=train_mode,
    )
    models_dir = config.resolve_path("paths.models_dir")
    model_path = models_dir / "window_model.joblib"
    metadata_path = models_dir / "window_metadata.json"
    save_window_bundle(model_path, bundle)
    metadata = {
        "metadata_schema_version": 1,
        "model_version": model_version,
        "created_at_utc": utc_now_iso(),
        "config_hash": config.hash(),
        "train_mode": train_mode,
        "context": {
            "window_seconds": context_settings.window_seconds,
            "group_by": context_settings.group_by,
        },
        "features": {
            "volume": list(WINDOW_VOLUME_FEATURES),
            "service": list(WINDOW_SERVICE_FEATURES),
        },
        "thresholds": {
            "volume": volume_threshold,
            "service": service_threshold,
        },
        "percentiles": {
            "volume": settings.volume_percentile,
            "service": settings.service_percentile,
        },
        "model_params": {
            "n_estimators": settings.n_estimators,
            "max_samples": settings.max_samples,
            "random_state": settings.random_state,
            "n_jobs": settings.n_jobs,
        },
        "counts": {
            "windows_total": int(len(windows)),
            "windows_train": int(len(train_windows)),
            "windows_validation": int(len(validation_windows)),
            "flows_total": int(len(benign_frame)),
        },
        "time_split": {
            "train_start_utc": _iso(split.train_start),
            "train_end_utc": _iso(split.train_end),
            "validation_start_utc": _iso(split.validation_start),
            "validation_end_utc": _iso(split.validation_end),
        },
        "validation_fpr": {
            "volume": float(np.mean(volume_val > volume_threshold)),
            "service": float(np.mean(service_val > service_threshold)),
            "union": float(
                np.mean(
                    (volume_val > volume_threshold) | (service_val > service_threshold)
                )
            ),
        },
        "validation_score_stats": {
            "volume": score_stats(volume_val),
            "service": score_stats(service_val),
        },
        "data": {
            "manifest": str(manifest_path),
            "manifest_sha256": manifest_sha256,
            "files": list(files),
        },
        "libraries": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "scikit_learn": sklearn.__version__,
        },
    }
    _write_json(metadata_path, metadata)
    logger.info(
        "Window model trained",
        extra={
            "model_version": model_version,
            "windows_train": len(train_windows),
            "windows_validation": len(validation_windows),
            "volume_threshold": volume_threshold,
            "service_threshold": service_threshold,
        },
    )
    return {
        "enabled": True,
        "model_version": model_version,
        "model_path": str(model_path),
        "metadata_path": str(metadata_path),
        "volume_threshold": volume_threshold,
        "service_threshold": service_threshold,
        "windows_train": int(len(train_windows)),
        "windows_validation": int(len(validation_windows)),
        "models_dir": str(models_dir),
    }


def _iso(value: Any) -> str:
    timestamp = pd.Timestamp(value)
    if timestamp.tzinfo is None:
        timestamp = timestamp.tz_localize("UTC")
    return timestamp.tz_convert("UTC").isoformat().replace("+00:00", "Z")


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    temporary = path.with_name(path.name + ".tmp")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink(missing_ok=True)


def score_windows(
    bundle: WindowModelBundle, windows: pd.DataFrame
) -> tuple[np.ndarray, np.ndarray]:
    volume = anomaly_scores(
        bundle.volume_model, windows.loc[:, list(WINDOW_VOLUME_FEATURES)].fillna(0.0)
    )
    service = anomaly_scores(
        bundle.service_model, windows.loc[:, list(WINDOW_SERVICE_FEATURES)].fillna(0.0)
    )
    return volume, service


def window_flags(
    bundle: WindowModelBundle, windows: pd.DataFrame
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    volume, service = score_windows(bundle, windows)
    volume_flag = is_anomaly(volume, bundle.volume_threshold)
    service_flag = is_anomaly(service, bundle.service_threshold)
    return volume, service, volume_flag, service_flag, volume_flag | service_flag
