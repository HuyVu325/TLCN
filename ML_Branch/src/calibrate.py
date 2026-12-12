#!/usr/bin/env python
"""Calibrate the runtime threshold on benign testbed data — without retraining.

Subcommands
-----------
``split-testbed``
    Split a benign testbed flow CSV chronologically into calibrate (earlier)
    and held-out (later) CSV files.  Writes ``paths.testbed_split`` with row
    counts and exact UTC ranges so the two parts can be checked for overlap.

``threshold``
    Recompute ``threshold = percentile(P)`` from the calibrate CSV, update
    ``model.joblib`` and ``metadata.json``, and append the old threshold to
    ``threshold_history``.  The Isolation Forest model itself is untouched.

Example:
    python src/calibrate.py split-testbed --config config.yaml --input benign.csv
    python src/calibrate.py threshold --config config.yaml
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
import pandas as pd

from src.config import Config, ConfigError, ensure_project_dirs, load_config
from src.context_features import (
    compute_context_features,
    context_settings_from_config,
    model_feature_columns,
)
from src.features import (
    FeatureError,
    SchemaError,
    extra_aliases_from_config,
    ignored_columns_from_config,
    parse_timestamp_column,
    preprocessor_settings_from_config,
    read_flow_csv,
    runtime_timestamp_settings_from_config,
)
from src.labels import LabelError, label_taxonomy_from_config
from src.logging_utils import setup_logging
from src.manifest import ManifestError, sha256_file
from src.model_io import ModelArtifactError, ModelBundle, load_model_bundle, save_model_bundle
from src.reporting import utc_now_iso, write_json_atomic
from src.schema import CANONICAL_FEATURES, LABEL_COLUMN
from src.scoring import ScoringError, anomaly_scores, score_stats, threshold_at_percentile
from src.splitting import SplitError, time_split

logger = logging.getLogger("calibrate")


class CalibrateError(ValueError):
    """Calibration or testbed split cannot proceed."""


def _iso(value: Any) -> str:
    timestamp = pd.Timestamp(value)
    if timestamp.tzinfo is None:
        timestamp = timestamp.tz_localize("UTC")
    return timestamp.tz_convert("UTC").isoformat().replace("+00:00", "Z")


def _relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return str(path)


def _read_flow_csv(config: Config, path: str | Path, *, require_label: bool = False):
    return read_flow_csv(
        path,
        extra_aliases=extra_aliases_from_config(config),
        ignored_columns=ignored_columns_from_config(config),
        require_metadata=True,
        require_label=require_label,
        allow_extra_columns=bool(config.get("preprocessing.allow_extra_columns")),
    )


def _filter_benign_if_labelled(
    config: Config, frame: pd.DataFrame, *, source: str
) -> tuple[pd.DataFrame, dict[str, int]]:
    if LABEL_COLUMN not in frame.columns:
        return frame, {}
    taxonomy = label_taxonomy_from_config(config)
    classified = taxonomy.classify(frame[LABEL_COLUMN], source=source)
    mask = classified["is_benign"].to_numpy(dtype=bool)
    excluded = (
        classified.loc[~mask, "label_raw"].fillna("<MISSING>").astype(str).value_counts()
    )
    excluded_counts = {str(label): int(count) for label, count in excluded.items()}
    if excluded_counts:
        logger.warning("Excluded non-benign rows from benign testbed input", extra=excluded_counts)
    return frame.loc[mask].reset_index(drop=True), excluded_counts


# ---------------------------------------------------------------------------
# Split benign testbed
# ---------------------------------------------------------------------------


def split_testbed_benign(
    config: Config,
    input_csv: str | Path,
    *,
    split_output: str | Path | None = None,
    calibrate_output: str | Path | None = None,
    heldout_output: str | Path | None = None,
    write_report: bool = True,
) -> dict[str, Any]:
    ensure_project_dirs(config)
    source = Path(input_csv).expanduser().resolve()
    if not source.is_file():
        raise CalibrateError(f"Benign testbed CSV not found: {source}")

    frame = _read_flow_csv(config, source, require_label=False)
    frame, excluded = _filter_benign_if_labelled(
        config, frame, source=str(source)
    )
    if frame.empty:
        raise CalibrateError("No benign rows remain in the testbed CSV")
    timestamp_settings = runtime_timestamp_settings_from_config(config)
    timestamps = parse_timestamp_column(
        frame,
        settings=timestamp_settings,
        source=str(source),
    )
    order = timestamps.sort_values(kind="mergesort").index.to_numpy()
    frame = frame.iloc[order].reset_index(drop=True)
    timestamps = timestamps.iloc[order].reset_index(drop=True)

    fraction = float(config.get("split.testbed_calibration_fraction"))
    split = time_split(timestamps, fraction, source=str(source))
    calibrate = frame.loc[split.train_mask].reset_index(drop=True)
    held_out = frame.loc[split.validation_mask].reset_index(drop=True)

    if split.train_end >= split.validation_start:
        raise CalibrateError("Calibrate and held-out periods overlap")

    calibrate_path = Path(calibrate_output) if calibrate_output else config.resolve_path(
        "paths.testbed_calibrate_flows"
    )
    heldout_path = Path(heldout_output) if heldout_output else config.resolve_path(
        "paths.testbed_heldout_flows"
    )
    split_path = Path(split_output) if split_output else config.resolve_path(
        "paths.testbed_split"
    )
    calibrate_path.parent.mkdir(parents=True, exist_ok=True)
    heldout_path.parent.mkdir(parents=True, exist_ok=True)

    columns = [c for c in calibrate.columns if c not in {"__source_file"}]
    calibrate.loc[:, columns].to_csv(calibrate_path, index=False)
    held_out.loc[:, columns].to_csv(heldout_path, index=False)

    artifact: dict[str, Any] = {
        "schema_version": 1,
        "created_at_utc": utc_now_iso(),
        "config_hash": config.hash(),
        "runtime_timezone": timestamp_settings.source_timezone,
        "source": {
            "file": _relative(source, config.root),
            "sha256": sha256_file(source),
            "rows": int(len(frame)),
            "excluded_non_benign": excluded,
        },
        "calibration_fraction_requested": fraction,
        "calibration_fraction_actual": float(split.actual_fraction),
        "cutoff_utc": _iso(split.cutoff_utc),
        "calibration": {
            "file": _relative(calibrate_path, config.root),
            "sha256": sha256_file(calibrate_path),
            "rows": int(len(calibrate)),
            "start_utc": _iso(split.train_start),
            "end_utc": _iso(split.train_end),
        },
        "held_out": {
            "file": _relative(heldout_path, config.root),
            "sha256": sha256_file(heldout_path),
            "rows": int(len(held_out)),
            "start_utc": _iso(split.validation_start),
            "end_utc": _iso(split.validation_end),
        },
        "overlap": bool(split.train_end >= split.validation_start),
    }
    split_path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(split_path, artifact)
    if write_report:
        report = config.resolve_path("paths.reports_dir") / "testbed_benign_split.json"
        write_json_atomic(report, artifact)
    logger.info(
        "Testbed benign split complete",
        extra={
            "calibration_rows": len(calibrate),
            "heldout_rows": len(held_out),
            "cutoff_utc": artifact["cutoff_utc"],
        },
    )
    return artifact


def load_split_artifact(config: Config, path: str | Path | None = None) -> dict[str, Any]:
    p = Path(path) if path else config.resolve_path("paths.testbed_split")
    if not p.exists():
        raise CalibrateError(
            f"Testbed split artifact not found: {p}. Run calibrate.py split-testbed first."
        )
    data = json.loads(p.read_text(encoding="utf-8"))
    for key in ("cutoff_utc", "calibration", "held_out"):
        if key not in data:
            raise CalibrateError(f"Testbed split artifact {p} is missing {key!r}")
    return data


# ---------------------------------------------------------------------------
# Threshold calibration
# ---------------------------------------------------------------------------


def _load_bundle_and_metadata(
    config: Config, model_path: str | Path | None = None
) -> tuple[ModelBundle, dict[str, Any], Path, Path]:
    models_dir = config.resolve_path("paths.models_dir")
    bundle_path = Path(model_path) if model_path else models_dir / "model.joblib"
    metadata_path = models_dir / "metadata.json"
    bundle = load_model_bundle(bundle_path)
    if not metadata_path.exists():
        raise CalibrateError(f"Model metadata not found: {metadata_path}")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if metadata.get("model_version") != bundle.model_version:
        raise CalibrateError("metadata model_version does not match model artifact")
    if list(metadata.get("feature_columns", [])) != list(bundle.feature_columns):
        raise CalibrateError("metadata feature_columns do not match model artifact")
    return bundle, metadata, bundle_path, metadata_path


def calibrate_threshold(
    config: Config,
    *,
    calibrate_csv: str | Path | None = None,
    model_path: str | Path | None = None,
    write_report: bool = True,
) -> dict[str, Any]:
    ensure_project_dirs(config)
    calibrate_path = Path(calibrate_csv) if calibrate_csv else config.resolve_path(
        "paths.testbed_calibrate_flows"
    )
    if not calibrate_path.is_file():
        raise CalibrateError(
            f"Calibrate CSV not found: {calibrate_path}. Run split-testbed first."
        )
    bundle, metadata, bundle_path, metadata_path = _load_bundle_and_metadata(
        config, model_path
    )
    frame = _read_flow_csv(config, calibrate_path, require_label=False)
    frame, excluded = _filter_benign_if_labelled(
        config, frame, source=str(calibrate_path)
    )
    if frame.empty:
        raise CalibrateError("Calibrate CSV has no benign rows")

    context_settings = context_settings_from_config(config)
    model_features = model_feature_columns(context_settings)
    if tuple(model_features) != tuple(bundle.feature_columns):
        raise CalibrateError(
            "config context settings do not match the trained model feature list"
        )
    timestamp_settings = runtime_timestamp_settings_from_config(config)
    enriched = frame
    if context_settings.enabled:
        timestamps = parse_timestamp_column(
            frame,
            settings=timestamp_settings,
            source=str(calibrate_path),
        )
        context = compute_context_features(
            frame, timestamps, context_settings, source=str(calibrate_path)
        )
        enriched = frame.copy()
        for column in context.columns:
            enriched[column] = context[column]
    X = bundle.preprocessor.transform(
        enriched.loc[:, list(model_features)], source=str(calibrate_path)
    )
    scores = anomaly_scores(bundle.model, X)
    percentile = float(config.get("threshold.percentile"))
    new_threshold = threshold_at_percentile(scores, percentile)
    old_threshold = float(bundle.threshold)
    old_percentile = float(bundle.percentile)
    stats = score_stats(scores)

    bundle.threshold = new_threshold
    bundle.percentile = percentile
    save_model_bundle(bundle_path, bundle)

    history_entry = {
        "updated_at_utc": utc_now_iso(),
        "method": "percentile",
        "previous_threshold": old_threshold,
        "new_threshold": new_threshold,
        "previous_percentile": old_percentile,
        "new_percentile": percentile,
        "calibration_rows": int(len(scores)),
        "calibration_csv": _relative(calibrate_path, config.root),
        "calibration_csv_sha256": sha256_file(calibrate_path),
        "score_stats": stats,
        "config_hash": config.hash(),
        "model_version": bundle.model_version,
        "runtime_timezone": timestamp_settings.source_timezone,
    }
    history = list(metadata.get("threshold_history", []))
    history.append(history_entry)
    metadata["threshold_history"] = history
    metadata["threshold"] = new_threshold
    metadata["percentile"] = percentile
    metadata["calibration"] = history_entry
    metadata["updated_at_utc"] = history_entry["updated_at_utc"]
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(metadata_path, metadata)

    reloaded = load_model_bundle(bundle_path)
    if abs(reloaded.threshold - new_threshold) > 1e-12:
        raise CalibrateError("Reloaded model threshold does not match the new threshold")

    result = {
        "schema_version": 1,
        "updated_at_utc": history_entry["updated_at_utc"],
        "config_hash": config.hash(),
        "model_version": bundle.model_version,
        "runtime_timezone": timestamp_settings.source_timezone,
        "model_path": _relative(bundle_path, config.root),
        "metadata_path": _relative(metadata_path, config.root),
        "previous_threshold": old_threshold,
        "new_threshold": new_threshold,
        "previous_percentile": old_percentile,
        "new_percentile": percentile,
        "calibration_rows": int(len(scores)),
        "excluded_non_benign": excluded,
        "calibration_csv": history_entry["calibration_csv"],
        "calibration_csv_sha256": history_entry["calibration_csv_sha256"],
        "score_stats": stats,
        "threshold_history_length": len(history),
        "note": "Model was not retrained; only the threshold changed.",
    }
    if write_report:
        reports_dir = config.resolve_path("paths.reports_dir")
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        write_json_atomic(reports_dir / f"calibration_{stamp}.json", result)
        write_json_atomic(reports_dir / "calibration_latest.json", result)
    logger.info(
        "Threshold calibrated",
        extra={
            "previous_threshold": old_threshold,
            "new_threshold": new_threshold,
            "rows": len(scores),
        },
    )
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--log-level", default="INFO")
    subparsers = parser.add_subparsers(dest="command", required=True)

    split = subparsers.add_parser("split-testbed", help="Split benign testbed by time")
    split.add_argument("--input", required=True, help="Benign testbed flow CSV")
    split.add_argument("--split-output", default=None)
    split.add_argument("--calibrate-output", default=None)
    split.add_argument("--heldout-output", default=None)

    threshold = subparsers.add_parser("threshold", help="Recalibrate threshold")
    threshold.add_argument("--calibrate-csv", default=None)
    threshold.add_argument("--model", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.log_level)
    try:
        config = load_config(args.config)
        if args.command == "split-testbed":
            result = split_testbed_benign(
                config,
                args.input,
                split_output=args.split_output,
                calibrate_output=args.calibrate_output,
                heldout_output=args.heldout_output,
            )
            print(
                f"Split benign testbed: calibrate={result['calibration']['rows']:,} "
                f"held_out={result['held_out']['rows']:,} "
                f"cutoff={result['cutoff_utc']} overlap={result['overlap']}"
            )
        else:
            result = calibrate_threshold(
                config,
                calibrate_csv=args.calibrate_csv,
                model_path=args.model,
            )
            print(
                f"Threshold {result['previous_threshold']:.10f} -> "
                f"{result['new_threshold']:.10f} using {result['calibration_rows']:,} "
                f"benign testbed flows (P={result['new_percentile']})"
            )
    except (
        ConfigError,
        CalibrateError,
        SchemaError,
        FeatureError,
        LabelError,
        ScoringError,
        SplitError,
        ModelArtifactError,
        ManifestError,
        OSError,
    ) as exc:
        logger.error("Calibration failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
