#!/usr/bin/env python
"""Train the Isolation Forest branch.

Policy enforced here (see README/REPORT_NOTES):

* only **BENIGN** flows from **Monday** are used;
* Monday is split chronologically (first part train, last part validation);
* Tuesday–Friday are never read by training;
* labels are used only to filter the training set, never as model input;
* threshold = percentile(P) of anomaly scores on Monday validation benign flows;
* ``anomaly_score = -score_samples``; ``predict()``/``contamination`` are not
  used to decide labels.

Usage:
    python src/train.py --config config.yaml
    python -m src.train --config config.yaml
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import logging
import os
import platform
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest

from src.config import Config, ConfigError, ensure_project_dirs, load_config
from src.context_features import (
    ContextFeatureError,
    compute_context_features,
    context_settings_from_config,
    model_feature_columns,
)
from src.daymap import DayMapError, load_day_map
from src.features import (
    FeatureError,
    FlowPreprocessor,
    SchemaError,
    extra_aliases_from_config,
    ignored_columns_from_config,
    parse_timestamp_column,
    preprocessor_settings_from_config,
    read_flow_csv,
    timestamp_settings_from_config,
)
from src.labels import LabelError, label_taxonomy_from_config
from src.logging_utils import setup_logging
from src.manifest import Manifest, ManifestError, load_manifest, sha256_file
from src.model_io import ModelArtifactError, ModelBundle, load_model_bundle, save_model_bundle
from src.schema import CANONICAL_FEATURES, LABEL_COLUMN
from src.scoring import ScoringError, anomaly_scores, score_stats, threshold_at_percentile
from src.splitting import SplitError, TimeSplit, time_split
from src.window_model import (
    WindowModelError,
    train_window_model,
    window_settings_from_config,
)

logger = logging.getLogger("train")


class TrainError(ValueError):
    """Training cannot proceed under the project data policy."""


@dataclass
class TrainingResult:
    model_path: Path
    metadata_path: Path
    bundle: ModelBundle
    metadata: dict[str, Any]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _utc_now_iso() -> str:
    return (
        dt.datetime.now(dt.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _utc_iso(value: Any) -> str:
    timestamp = pd.Timestamp(value)
    if timestamp.tzinfo is None:
        timestamp = timestamp.tz_localize("UTC")
    return timestamp.tz_convert("UTC").isoformat().replace("+00:00", "Z")


def _relative_to_root(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return str(path)


def _git_info(root: Path) -> tuple[str | None, bool | None]:
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if commit.returncode != 0 or not commit.stdout.strip():
            return None, None
        status = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        dirty = bool(status.stdout.strip()) if status.returncode == 0 else None
        return commit.stdout.strip(), dirty
    except (OSError, subprocess.SubprocessError):
        return None, None


def _library_versions() -> dict[str, str]:
    return {
        "python": platform.python_version(),
        "numpy": np.__version__,
        "pandas": pd.__version__,
        "scikit_learn": sklearn.__version__,
    }


# ---------------------------------------------------------------------------
# Data loading / policy
# ---------------------------------------------------------------------------


def load_monday_flows(
    config: Config,
    day_map,
    manifest: Manifest,
) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    """Read only Monday files (mode A), verifying each against the manifest."""
    files = day_map.files_for("monday")
    if not files:
        raise TrainError(
            "day_map.yaml has no Monday files; training requires Monday BENIGN "
            "flows only."
        )

    extra_aliases = extra_aliases_from_config(config)
    ignored = ignored_columns_from_config(config)
    allow_extra = bool(config.get("preprocessing.allow_extra_columns"))

    frames: list[pd.DataFrame] = []
    file_info: list[dict[str, Any]] = []
    for path in files:
        digest = manifest.verify(path, day_map.raw_dir)
        frame = read_flow_csv(
            path,
            extra_aliases=extra_aliases,
            ignored_columns=ignored,
            require_metadata=True,
            require_label=True,
            allow_extra_columns=allow_extra,
        )
        relative = day_map.relative_path(path)
        frame = frame.copy()
        frame["__source_file"] = relative
        info = {
            "file": relative,
            "sha256": digest,
            "rows": int(len(frame)),
            "size_bytes": int(path.stat().st_size),
        }
        file_info.append(info)
        frames.append(frame)
        logger.info(
            "Loaded Monday flow file",
            extra={"file": relative, "rows": len(frame), "sha256": digest},
        )

    if not frames:
        raise TrainError("No Monday flow data loaded")
    combined = pd.concat(frames, ignore_index=True)
    return combined, file_info


def load_prepared_training_flows(
    config: Config,
) -> tuple[pd.DataFrame, list[dict[str, Any]], Path, str]:
    """Mode B: load the CSV/manifest produced by prepare_training_flows.sh."""
    manifest_path = config.resolve_path("paths.train_flows_manifest")
    if not manifest_path.is_file():
        raise TrainError(
            f"Prepared training manifest not found: {manifest_path}. Run "
            f"bash scripts/prepare_training_flows.sh --mode B first."
        )
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = data.get("files")
    if not isinstance(entries, list) or not entries:
        raise TrainError(f"Prepared training manifest has no files: {manifest_path}")

    extra_aliases = extra_aliases_from_config(config)
    ignored = ignored_columns_from_config(config)
    allow_extra = bool(config.get("preprocessing.allow_extra_columns"))
    frames: list[pd.DataFrame] = []
    file_info: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict) or "file" not in entry or "sha256" not in entry:
            raise TrainError(f"Malformed prepared manifest entry: {entry!r}")
        path = Path(str(entry["file"]))
        if not path.is_absolute():
            path = (config.root / path).resolve()
        if not path.is_file():
            raise TrainError(f"Prepared training CSV not found: {path}")
        digest = sha256_file(path)
        if digest != str(entry["sha256"]):
            raise TrainError(
                f"Hash mismatch for prepared training CSV {path.name}: "
                f"manifest={entry['sha256']}, actual={digest}"
            )
        frame = read_flow_csv(
            path,
            extra_aliases=extra_aliases,
            ignored_columns=ignored,
            require_metadata=True,
            require_label=False,
            allow_extra_columns=allow_extra,
        )
        # The Monday pcap is benign by construction; runtime CICFlowMeter
        # output has no ground-truth label.
        frame = frame.copy()
        frame[LABEL_COLUMN] = "BENIGN"
        frame["__source_file"] = path.name
        file_info.append(
            {
                "file": str(entry["file"]),
                "sha256": digest,
                "rows": int(len(frame)),
                "size_bytes": int(path.stat().st_size),
            }
        )
        frames.append(frame)
        logger.info(
            "Loaded prepared training CSV",
            extra={"file": str(path), "rows": len(frame), "sha256": digest},
        )
    combined = pd.concat(frames, ignore_index=True)
    manifest_sha = sha256_file(manifest_path)
    return combined, file_info, manifest_path, manifest_sha


def filter_benign_monday(
    config: Config,
    frame: pd.DataFrame,
) -> tuple[pd.DataFrame, dict[str, int], dict[str, int]]:
    """Keep only benign rows; unknown labels raise (strict taxonomy)."""
    taxonomy = label_taxonomy_from_config(config)
    classified = taxonomy.classify(frame[LABEL_COLUMN], source="Monday flows")
    benign_mask = classified["is_benign"].to_numpy(dtype=bool)
    benign = frame.loc[benign_mask].reset_index(drop=True)

    label_counts_series = (
        classified["label_raw"].fillna("<MISSING>").astype(str).value_counts()
    )
    label_counts = {
        str(label): int(count) for label, count in label_counts_series.items()
    }
    excluded_series = (
        classified.loc[~benign_mask, "label_raw"]
        .fillna("<MISSING>")
        .astype(str)
        .value_counts()
    )
    excluded = {str(label): int(count) for label, count in excluded_series.items()}

    if benign.empty:
        raise TrainError(
            "No benign Monday flows remain after label filtering; cannot train."
        )
    if excluded:
        logger.warning(
            "Excluded non-benign Monday flows from training",
            extra={"excluded_labels": excluded},
        )
    return benign, label_counts, excluded


def add_context_features(
    frame: pd.DataFrame,
    config: Config,
    *,
    source: str,
) -> tuple[pd.DataFrame, tuple[str, ...]]:
    """Attach configured context columns; return frame + model feature list."""
    settings = context_settings_from_config(config)
    model_features = model_feature_columns(settings)
    if not settings.enabled:
        return frame, model_features
    timestamps = parse_timestamp_column(
        frame,
        settings=timestamp_settings_from_config(config),
        source=source,
    )
    context = compute_context_features(
        frame, timestamps, settings, source=source
    )
    if context.empty:
        return frame, model_features
    enriched = frame.copy()
    for column in context.columns:
        enriched[column] = context[column]
    logger.info(
        "Context features attached",
        extra={
            "rows": len(enriched),
            "context_features": len(context.columns),
            "window_seconds": settings.window_seconds,
            "group_by": settings.group_by,
        },
    )
    return enriched, model_features


def chronological_split(
    benign: pd.DataFrame,
    config: Config,
) -> tuple[pd.DataFrame, pd.DataFrame, TimeSplit]:
    """Sort benign Monday flows by time and split into train/validation."""
    timestamps = parse_timestamp_column(
        benign,
        settings=timestamp_settings_from_config(config),
        source="Monday benign flows",
    )
    if timestamps.isna().any():
        raise TrainError("Monday timestamps contain NaT after parsing")

    order = timestamps.sort_values(kind="mergesort").index.to_numpy()
    benign = benign.iloc[order].reset_index(drop=True)
    timestamps = timestamps.iloc[order].reset_index(drop=True)

    fraction = float(config.get("split.validation_fraction"))
    split = time_split(timestamps, fraction, source="Monday benign flows")
    train = benign.loc[split.train_mask].reset_index(drop=True)
    validation = benign.loc[split.validation_mask].reset_index(drop=True)
    return train, validation, split


# ---------------------------------------------------------------------------
# Fit / metadata
# ---------------------------------------------------------------------------


def fit_isolation_forest(
    config: Config,
    train_frame: pd.DataFrame,
    validation_frame: pd.DataFrame,
    model_features: Sequence[str],
) -> tuple[ModelBundle, dict[str, Any]]:
    settings = preprocessor_settings_from_config(config)
    feature_columns = list(model_features)

    preprocessor = FlowPreprocessor.fit(
        train_frame.loc[:, feature_columns],
        settings,
        feature_columns=model_features,
        source="Monday benign train",
    )
    X_train = preprocessor.transform(
        train_frame.loc[:, feature_columns], source="Monday benign train"
    )
    X_validation = preprocessor.transform(
        validation_frame.loc[:, feature_columns],
        source="Monday benign validation",
    )
    if X_train.empty or X_validation.empty:
        raise TrainError("Preprocessing removed all train/validation rows")

    params = {
        "n_estimators": int(config.get("model.n_estimators")),
        "max_samples": config.get("model.max_samples"),
        "random_state": int(config.get("model.random_state")),
        "n_jobs": int(config.get("model.n_jobs")),
    }
    model = IsolationForest(
        n_estimators=params["n_estimators"],
        max_samples=params["max_samples"],
        random_state=params["random_state"],
        n_jobs=params["n_jobs"],
        contamination="auto",  # never used to derive labels
        verbose=0,
    )
    model.fit(X_train)

    train_scores = anomaly_scores(model, X_train)
    validation_scores = anomaly_scores(model, X_validation)
    percentile = float(config.get("threshold.percentile"))
    threshold = threshold_at_percentile(validation_scores, percentile)
    validation_anomaly_rate = float(
        np.mean(validation_scores > threshold)
    )

    stats = {
        "train": score_stats(train_scores),
        "validation": score_stats(validation_scores),
        "validation_anomaly_rate": validation_anomaly_rate,
        "n_train_model": int(len(X_train)),
        "n_validation_model": int(len(X_validation)),
    }

    # ModelBundle is completed with model_version by run_training().
    bundle = ModelBundle(
        model=model,
        preprocessor=preprocessor,
        threshold=threshold,
        percentile=percentile,
        model_version="PENDING",
        train_mode=str(config.get("train.mode")).upper(),
        feature_columns=model_features,
    )
    return bundle, stats


def _dataset_hash(file_info: list[dict[str, Any]]) -> str:
    digest = hashlib.sha256()
    for info in sorted(file_info, key=lambda item: item["file"]):
        digest.update(info["sha256"].encode("ascii"))
        digest.update(b"  ")
        digest.update(info["file"].encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def build_metadata(
    config: Config,
    *,
    model_version: str,
    created_at: str,
    train_mode: str,
    source_timezone: str,
    files: list[dict[str, Any]],
    manifest_path: Path,
    manifest_sha256: str,
    label_counts: dict[str, int],
    excluded: dict[str, int],
    split: TimeSplit,
    bundle: ModelBundle,
    stats: dict[str, Any],
    rows_read: int,
    benign_rows: int,
    window_model_info: dict[str, Any],
) -> dict[str, Any]:
    settings = bundle.preprocessor.settings
    model_params = {
        "n_estimators": int(config.get("model.n_estimators")),
        "max_samples": config.get("model.max_samples"),
        "random_state": int(config.get("model.random_state")),
        "n_jobs": int(config.get("model.n_jobs")),
        "contamination": "auto (not used for labels)",
    }
    validation_fraction = float(config.get("split.validation_fraction"))
    context_settings = context_settings_from_config(config)
    window_info = dict(window_model_info)
    context_count = len(bundle.feature_columns) - len(CANONICAL_FEATURES)
    warnings: list[str] = []
    if context_settings.enabled:
        warnings.append(
            "context features are enabled: behavioural aggregates over "
            f"{context_settings.window_seconds}s windows grouped by "
            f"{context_settings.group_by}; raw identifiers are not model input"
        )
    if train_mode == "A":
        warnings.append(
            "train_mode=A: training flows come from complete CICIDS2017 CSV "
            "flows, while runtime CICFlowMeter flows are cut at ~60 s pcap "
            "boundaries; distributions can differ (truncated flows at file edges)."
        )
    elif train_mode == "B":
        warnings.append(
            "train_mode=B: training flows were produced from Monday pcap cut "
            "into 60 s chunks with the runtime CICFlowMeter build; flow cut at "
            "chunk boundaries still differs from complete-flow capture."
        )
    if excluded:
        warnings.append(
            f"Excluded {sum(excluded.values())} non-benign Monday flow(s) from "
            f"training: {json.dumps(excluded, ensure_ascii=False, sort_keys=True)}"
        )
    if settings.log1p:
        warnings.append("log1p preprocessing was enabled for this model")
    if window_info.get("enabled"):
        warnings.append(
            "window-level detector is enabled for DoS/PortScan/BruteForce; its "
            "alerts are evaluated as windows (Src IP x 60 s), not individual flows"
        )

    git_commit, git_dirty = _git_info(config.root)
    metadata: dict[str, Any] = {
        "metadata_schema_version": 1,
        "model_version": model_version,
        "created_at_utc": created_at,
        "train_date_utc": created_at[:10],
        "project": config.get("project.name"),
        "config_hash": config.hash(),
        "config_path": _relative_to_root(config.config_path, config.root),
        "train_mode": train_mode,
        "train_day": "monday",
        "extractor_version": config.get("extractor.version"),
        "source_timezone": source_timezone,
        "seed": {
            "project_seed": int(config.get("project.seed")),
            "model_random_state": int(config.get("model.random_state")),
        },
        "data": {
            "manifest": _relative_to_root(manifest_path, config.root),
            "manifest_sha256": manifest_sha256,
            "dataset_hash": _dataset_hash(files),
            "files": files,
        },
        "counts": {
            "rows_read": int(rows_read),
            "benign_rows": int(benign_rows),
            "excluded_non_benign": int(sum(excluded.values())),
            "label_counts_monday": label_counts,
            "excluded_non_benign_labels": excluded,
            "train_rows_requested": int(split.n_train),
            "validation_rows_requested": int(split.n_validation),
            "train_rows_model": int(stats["n_train_model"]),
            "validation_rows_model": int(stats["n_validation_model"]),
        },
        "time_split": {
            "method": "by_time",
            "validation_fraction_requested": validation_fraction,
            "validation_fraction_actual": float(split.actual_fraction),
            "cutoff_utc": _utc_iso(split.cutoff_utc),
            "train_start_utc": _utc_iso(split.train_start),
            "train_end_utc": _utc_iso(split.train_end),
            "validation_start_utc": _utc_iso(split.validation_start),
            "validation_end_utc": _utc_iso(split.validation_end),
        },
        "feature_columns": list(bundle.feature_columns),
        "feature_count": len(bundle.feature_columns),
        "base_feature_count": len(CANONICAL_FEATURES),
        "context_feature_count": context_count,
        "context": {
            "enabled": context_settings.enabled,
            "window_seconds": context_settings.window_seconds,
            "group_by": context_settings.group_by,
            "features": list(context_settings.selected_features()),
        },
        "preprocessing": {
            "nan_policy": settings.nan_policy,
            "log1p": settings.log1p,
            "log1p_features": list(settings.resolved_log1p_features()),
            "allow_negative_features": list(settings.allow_negative_features),
            "medians": dict(bundle.preprocessor.medians),
        },
        "model": {
            "type": "IsolationForest",
            "params": model_params,
        },
        "threshold": float(bundle.threshold),
        "percentile": float(bundle.percentile),
        "score_definition": (
            "anomaly_score = -model.score_samples(X); "
            "is_anomaly = anomaly_score > threshold"
        ),
        "score_stats": {
            "train": stats["train"],
            "validation": stats["validation"],
        },
        "validation_anomaly_rate": float(stats["validation_anomaly_rate"]),
        "libraries": _library_versions(),
        "git_commit": git_commit,
        "git_dirty": git_dirty,
        "window_model": window_model_info,
        "warnings": warnings,
    }
    return metadata


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink(missing_ok=True)
    return path


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def run_training(config: Config) -> TrainingResult:
    mode = str(config.get("train.mode")).upper()
    if mode not in {"A", "B"}:
        raise TrainError(f"Unknown train.mode {mode!r}; expected A or B")
    if not bool(config.get("train.benign_only", True)):
        raise TrainError(
            "train.benign_only must be true: this is semi-supervised novelty "
            "detection trained on benign Monday flows only."
        )
    if str(config.get("train.day", "monday")).strip().lower() != "monday":
        raise TrainError("Training is restricted to Monday (CICIDS2017 policy).")

    ensure_project_dirs(config)
    if mode == "A":
        day_map = load_day_map(
            config.resolve_path("paths.day_map"),
            config.resolve_path("paths.raw_dir"),
            require_exists=True,
        )
        manifest = load_manifest(config.resolve_path("paths.manifest"))
        logger.info("Loading only Monday relabel CSV", extra={"train_mode": mode})
        frame, files = load_monday_flows(config, day_map, manifest)
        manifest_path = config.resolve_path("paths.manifest")
        manifest_sha = manifest.sha256
    else:
        logger.info("Loading prepared 60 s-chunk training flows", extra={"train_mode": mode})
        frame, files, manifest_path, manifest_sha = load_prepared_training_flows(config)
    rows_read = int(len(frame))

    benign, label_counts, excluded = filter_benign_monday(config, frame)
    benign_rows = int(len(benign))
    logger.info(
        "Monday label filtering complete",
        extra={
            "rows_read": rows_read,
            "benign_rows": benign_rows,
            "excluded": excluded,
        },
    )

    benign, model_features = add_context_features(
        benign, config, source="Monday benign flows"
    )
    train_frame, validation_frame, split = chronological_split(benign, config)
    logger.info(
        "Chronological split complete",
        extra={
            "train_rows": int(len(train_frame)),
            "validation_rows": int(len(validation_frame)),
            "cutoff_utc": _utc_iso(split.cutoff_utc),
        },
    )

    bundle, stats = fit_isolation_forest(
        config, train_frame, validation_frame, model_features
    )

    window_info: dict[str, Any] = {"enabled": False}
    if window_settings_from_config(config).enabled:
        window_info = train_window_model(
            config,
            benign,
            files=files,
            manifest_path=manifest_path,
            manifest_sha256=manifest_sha,
            train_mode=mode,
            source="Monday benign windows",
        )
        logger.info("Window-level detector trained", extra=window_info)

    created_at = _utc_now_iso()
    model_version = (
        f"if-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-"
        f"{config.hash()[:8]}"
    )
    bundle.model_version = model_version

    metadata = build_metadata(
        config,
        model_version=model_version,
        created_at=created_at,
        train_mode=mode,
        source_timezone=str(config.get("dataset.source_timezone")),
        files=files,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        label_counts=label_counts,
        excluded=excluded,
        split=split,
        bundle=bundle,
        stats=stats,
        rows_read=rows_read,
        benign_rows=benign_rows,
        window_model_info=window_info,
    )

    models_dir = config.resolve_path("paths.models_dir")
    model_path = models_dir / "model.joblib"
    metadata_path = models_dir / "metadata.json"
    save_model_bundle(model_path, bundle)
    _write_json_atomic(metadata_path, metadata)

    # Sanity check: reloadable and threshold consistent.
    reloaded = load_model_bundle(model_path)
    if reloaded.threshold != bundle.threshold:
        raise TrainError("Reloaded model threshold differs from the trained threshold")

    logger.info(
        "Training completed",
        extra={
            "model_version": model_version,
            "model_path": str(model_path),
            "metadata_path": str(metadata_path),
            "threshold": float(bundle.threshold),
            "percentile": float(bundle.percentile),
            "train_rows": int(len(train_frame)),
            "validation_rows": int(len(validation_frame)),
        },
    )
    return TrainingResult(
        model_path=model_path,
        metadata_path=metadata_path,
        bundle=reloaded,
        metadata=metadata,
    )


def format_training_summary(result: TrainingResult) -> str:
    meta = result.metadata
    counts = meta["counts"]
    split = meta["time_split"]
    stats = meta["score_stats"]
    val = stats["validation"]
    train = stats["train"]
    return "\n".join(
        [
            "=" * 78,
            f"Model version : {meta['model_version']}",
            f"Features      : {meta['feature_count']} "
            f"({meta['base_feature_count']} base + {meta['context_feature_count']} context)",
            f"Train mode    : {meta['train_mode']}  (Monday only, benign only)",
            f"Files         : {', '.join(f['file'] for f in meta['data']['files'])}",
            f"Rows read     : {counts['rows_read']:,}  benign={counts['benign_rows']:,}  "
            f"excluded_non_benign={counts['excluded_non_benign']:,}",
            f"Train rows    : {counts['train_rows_model']:,} "
            f"(before preprocess {counts['train_rows_requested']:,})",
            f"Validation    : {counts['validation_rows_model']:,} "
            f"(before preprocess {counts['validation_rows_requested']:,})",
            f"Time split    : train {split['train_start_utc']} .. {split['train_end_utc']}",
            f"                val   {split['validation_start_utc']} .. {split['validation_end_utc']}",
            f"                actual validation fraction={split['validation_fraction_actual']:.6f}",
            f"Train scores  : min={train['min']:.6f} median={train['median']:.6f} "
            f"P95={train['p95']:.6f} P99={train['p99']:.6f} max={train['max']:.6f}",
            f"Val scores    : min={val['min']:.6f} median={val['median']:.6f} "
            f"P95={val['p95']:.6f} P99={val['p99']:.6f} max={val['max']:.6f}",
            f"Threshold     : {meta['threshold']:.10f}  (P={meta['percentile']})",
            f"Val anomaly % : {meta['validation_anomaly_rate'] * 100:.4f}%",
            f"Model         : {result.model_path}",
            f"Metadata      : {result.metadata_path}",
            *(
                [
                    f"Window model  : {meta['window_model'].get('model_version')} "
                    f"(volume threshold={meta['window_model'].get('volume_threshold'):.10f}, "
                    f"service threshold={meta['window_model'].get('service_threshold'):.10f})"
                ]
                if meta.get("window_model", {}).get("enabled")
                else []
            ),
            "=" * 78,
        ]
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument(
        "--log-level", default="INFO", help="DEBUG, INFO, WARNING, ERROR"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.log_level)
    try:
        config = load_config(args.config)
        result = run_training(config)
    except (
        ConfigError,
        DayMapError,
        ManifestError,
        SchemaError,
        FeatureError,
        LabelError,
        TrainError,
        ModelArtifactError,
        SplitError,
        ScoringError,
        WindowModelError,
        OSError,
    ) as exc:
        logger.error("Training failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(format_training_summary(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
