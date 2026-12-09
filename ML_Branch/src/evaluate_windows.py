"""Window-level evaluation of the behavioural detector.

Metrics are per (Src IP, 60 s window), not per flow:

* FPR = flagged benign-only windows / all benign-only windows;
* recall per attack category = flagged windows containing that category;
* a window with any attack flow is positive for overall recall; per-category
  recall uses windows containing that category;
* windows can contain several attack types; each category gets credit.

The thresholds are calibrated on Monday validation benign windows; this script
never chooses them from Tue–Fri.
"""

from __future__ import annotations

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
from sklearn.metrics import average_precision_score, roc_auc_score

from src.config import Config, ensure_project_dirs, load_config
from src.context_features import context_settings_from_config
from src.daymap import load_day_map
from src.evaluate import EvaluationError, _safe_auc, binary_metrics
from src.features import (
    extra_aliases_from_config,
    ignored_columns_from_config,
    parse_timestamp_column,
    read_flow_csv,
    timestamp_settings_from_config,
)
from src.labels import BENIGN_CATEGORY, label_taxonomy_from_config
from src.logging_utils import setup_logging
from src.reporting import markdown_table, update_auto_section, utc_now_iso, write_json_atomic
from src.window_model import (
    WindowModelError,
    build_windows,
    load_window_bundle,
    score_windows,
    window_flags,
    window_settings_from_config,
)

logger = logging.getLogger("evaluate_windows")

TUE_FRI = ("tuesday", "wednesday", "thursday", "friday")


class WindowEvaluationError(EvaluationError):
    """Window evaluation cannot proceed."""


def _iso(value: Any) -> str:
    timestamp = pd.Timestamp(value)
    if timestamp.tzinfo is None:
        timestamp = timestamp.tz_localize("UTC")
    return timestamp.tz_convert("UTC").isoformat().replace("+00:00", "Z")


def _check_bundle(config: Config):
    models_dir = config.resolve_path("paths.models_dir")
    bundle_path = models_dir / "window_model.joblib"
    metadata_path = models_dir / "window_metadata.json"
    if not bundle_path.is_file() or not metadata_path.is_file():
        raise WindowEvaluationError(
            f"Window model artifacts not found in {models_dir}; rerun train.py "
            "with window_model.enabled=true"
        )
    bundle = load_window_bundle(bundle_path)
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if metadata.get("model_version") != bundle.model_version:
        raise WindowEvaluationError("window metadata/model_version mismatch")
    if metadata.get("config_hash") != config.hash():
        raise WindowEvaluationError(
            "window metadata config_hash differs from current config; retrain"
        )
    settings = window_settings_from_config(config)
    if settings.volume_percentile != bundle.volume_percentile or (
        settings.service_percentile != bundle.service_percentile
    ):
        raise WindowEvaluationError(
            "window model percentiles differ from config; retrain"
        )
    return bundle, metadata


def _load_day_windows(config: Config, day: str, path: Path, window_seconds: int) -> pd.DataFrame:
    taxonomy = label_taxonomy_from_config(config)
    frame = read_flow_csv(
        path,
        extra_aliases=extra_aliases_from_config(config),
        ignored_columns=ignored_columns_from_config(config),
        require_metadata=True,
        require_label=True,
        allow_extra_columns=bool(config.get("preprocessing.allow_extra_columns")),
    )
    classified = taxonomy.classify(frame["Label"], source=str(path))
    timestamps = parse_timestamp_column(
        frame, settings=timestamp_settings_from_config(config), source=str(path)
    )
    context_settings = context_settings_from_config(config)
    windows = build_windows(
        frame,
        timestamps,
        context_settings,
        labels=~classified["is_benign"],
        categories=classified["category"],
        source=str(path),
    )
    windows["day"] = day
    return windows


def _category_recall(
    windows: pd.DataFrame, flags: np.ndarray
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    attack = windows["is_attack"].to_numpy(dtype=bool)
    for category in sorted(
        {
            category
            for categories in windows["categories"]
            for category in categories
            if category != BENIGN_CATEGORY
        }
    ):
        mask = windows["categories"].apply(
            lambda values: category in values
        ).to_numpy(dtype=bool)
        if not mask.any():
            continue
        flagged = int(flags[mask].sum())
        result[category] = {
            "windows": int(mask.sum()),
            "flagged": flagged,
            "recall": float(flagged / mask.sum()),
        }
    return result


def evaluate_windows(
    config: Config,
    *,
    write_reports: bool = True,
) -> dict[str, Any]:
    ensure_project_dirs(config)
    bundle, metadata = _check_bundle(config)
    day_map = load_day_map(
        config.resolve_path("paths.day_map"),
        config.resolve_path("paths.raw_dir"),
        require_exists=True,
    )
    windows_all: list[pd.DataFrame] = []
    files: list[dict[str, Any]] = []
    for day in TUE_FRI:
        for path in day_map.files_for(day):
            windows = _load_day_windows(config, day, path, bundle.window_seconds)
            windows_all.append(windows)
            files.append(
                {
                    "day": day,
                    "file": day_map.relative_path(path),
                    "windows": int(len(windows)),
                    "flows": int(windows["flow_count"].sum()),
                }
            )
            logger.info(
                "Windowed test file",
                extra={"day": day, "windows": len(windows)},
            )
    if not windows_all:
        raise WindowEvaluationError("No Tuesday–Friday windows")
    windows = pd.concat(windows_all, ignore_index=True)
    volume, service, volume_flag, service_flag, union = window_flags(bundle, windows)
    windows["volume_score"] = volume
    windows["service_score"] = service
    windows["volume_flag"] = volume_flag
    windows["service_flag"] = service_flag
    windows["flagged"] = union

    benign_mask = ~windows["is_attack"].to_numpy(dtype=bool)
    attack_mask = ~benign_mask
    overall = binary_metrics(attack_mask, union)
    fpr = float(union[benign_mask].mean()) if benign_mask.any() else None
    precision = (
        float(overall["tp"] / (overall["tp"] + overall["fp"]))
        if overall["tp"] + overall["fp"]
        else 0.0
    )
    category_recalls = _category_recall(windows, union)
    auc = _safe_auc(attack_mask, union.astype(float))
    # ROC/PR should use continuous scores, not the binary flags.
    scores = np.maximum(volume, service)
    auc_continuous = _safe_auc(attack_mask, scores)
    warnings: list[str] = []
    measured_fpr = fpr or 0.0
    if measured_fpr > 0.05:
        warnings.append(
            f"Window FPR {measured_fpr * 100:.3f}% is above 5%; inspect benign "
            f"windows before deployment"
        )
    low_recall = float(config.get("evaluation.low_recall_warning"))
    min_windows = int(config.get("evaluation.min_attack_flows_for_warning"))
    for category, stats in category_recalls.items():
        if stats["windows"] >= min_windows and stats["recall"] < low_recall:
            warnings.append(
                f"Window recall for {category} is {stats['recall'] * 100:.3f}% "
                f"(< {low_recall * 100:.3f}%) on {stats['windows']} windows"
            )

    generated_at = utc_now_iso()
    result: dict[str, Any] = {
        "schema_version": 1,
        "dataset": "cicids_windows",
        "unit": "window",
        "window_seconds": bundle.window_seconds,
        "group_by": bundle.group_by,
        "generated_at_utc": generated_at,
        "config_hash": config.hash(),
        "model_version": bundle.model_version,
        "thresholds": {
            "volume": bundle.volume_threshold,
            "service": bundle.service_threshold,
        },
        "percentiles": {
            "volume": bundle.volume_percentile,
            "service": bundle.service_percentile,
        },
        "data": {
            "files": files,
            "windows_total": int(len(windows)),
            "benign_windows": int(benign_mask.sum()),
            "attack_windows": int(attack_mask.sum()),
            "flows_total": int(windows["flow_count"].sum()),
        },
        "overall": {
            **overall,
            "precision": precision,
            "fpr": fpr,
            "recall": float(union[attack_mask].mean()) if attack_mask.any() else None,
        },
        "per_attack_category": category_recalls,
        "auc": {
            "binary": auc,
            "continuous_max_score": auc_continuous,
        },
        "warnings": warnings,
        "notes": [
            "Metrics are window-level (Src IP x window), not flow-level.",
            "A window is positive if it contains at least one attack flow; "
            "per-category windows may overlap.",
            "Thresholds were calibrated on Monday benign validation windows; "
            "Tue–Fri were not used to choose them.",
        ],
    }
    reports_dir = config.resolve_path("paths.reports_dir")
    if write_reports:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        report_path = reports_dir / f"evaluation_windows_{stamp}.json"
        write_json_atomic(report_path, result)
        write_json_atomic(reports_dir / "evaluation_windows_latest.json", result)
        result["report_path"] = str(report_path)
        try:
            update_auto_section(
                config.root / "REPORT_NOTES.md", "windows", _markdown(result)
            )
        except Exception as exc:
            logger.warning("Could not update REPORT_NOTES windows section: %s", exc)
    return result


def _markdown(result: dict[str, Any]) -> str:
    overall = result["overall"]
    rows = [
        [category, stats["windows"], stats["flagged"],
         f"{stats['recall'] * 100:.2f}%"]
        for category, stats in result["per_attack_category"].items()
    ]
    return "\n\n".join(
        [
            f"**Run:** {result['generated_at_utc']} — window model "
            f"`{result['model_version']}`, window={result['window_seconds']}s, "
            f"config `{result['config_hash'][:12]}…`",
            f"Unit: **window** (Src IP × {result['window_seconds']}s), "
            f"{result['data']['windows_total']:,} windows "
            f"({result['data']['benign_windows']:,} benign, "
            f"{result['data']['attack_windows']:,} attack).",
            f"Thresholds: volume P={result['percentiles']['volume']} "
            f"(`{result['thresholds']['volume']:.10f}`), service P="
            f"{result['percentiles']['service']} "
            f"(`{result['thresholds']['service']:.10f}`).",
            f"**Window FPR:** {overall['fpr'] * 100:.3f}% "
            f"({overall['fp']:,}/{result['data']['benign_windows']:,}); "
            f"**overall window recall:** {overall['recall'] * 100:.3f}% "
            f"({overall['tp']:,}/{result['data']['attack_windows']:,}).",
            "**Recall by attack category (window level):**",
            markdown_table(
                ["Category", "Windows", "Flagged", "Recall"], rows
            ) if rows else "(no attack windows)",
            "**WARNING:** " + ("; ".join(result["warnings"]) or "(none)"),
            "Window model phát hiện hành vi nhiều flow; không thay thế flow-level "
            "FPR. Dùng cho DoS/PortScan/BruteForce, kết hợp Snort/correlation.",
        ]
    )


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args(argv)
    setup_logging(args.log_level)
    try:
        config = load_config(args.config)
        result = evaluate_windows(config)
    except (Exception,) as exc:
        logger.error("Window evaluation failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    overall = result["overall"]
    print(
        f"Window FPR={overall['fpr'] * 100:.3f}% "
        f"overall recall={overall['recall'] * 100:.3f}% "
        f"windows={result['data']['windows_total']:,}"
    )
    for category, stats in result["per_attack_category"].items():
        print(f"  {category:15s} windows={stats['windows']:5d} "
              f"recall={stats['recall'] * 100:.2f}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
