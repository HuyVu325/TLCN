#!/usr/bin/env python
"""Evaluate the trained detector.

Two modes:

* ``--dataset cicids`` — Tuesday–Friday are the untouched test set.  Reports
  overall precision/recall/F1/FPR, benign FPR per day, per-attack-category
  detection, Tuesday–Friday FPR vs Monday validation, and a P sensitivity curve
  (FPR–Recall) that is explicitly **not** used to choose the threshold.
* ``--dataset testbed`` — labels runtime flows with ``ground_truth.csv``
  (interval + attacker/target IP), excludes ambiguous boundary flows, and only
  measures FPR on the benign held-out portion created by ``calibrate.py``.

Threshold and P always come from the trained/calibrated artifact and config;
this script never retrains or adjusts them.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from src.config import Config, ConfigError, ensure_project_dirs, load_config
from src.context_features import (
    ContextSettings,
    compute_context_features,
    context_settings_from_config,
    model_feature_columns,
)
from src.daymap import DayMapError, load_day_map
from src.features import (
    FeatureError,
    SchemaError,
    extra_aliases_from_config,
    ignored_columns_from_config,
    parse_timestamp_column,
    read_flow_csv,
    timestamp_settings_from_config,
)
from src.labels import BENIGN_CATEGORY, LabelError, label_taxonomy_from_config
from src.logging_utils import setup_logging
from src.manifest import ManifestError
from src.model_io import ModelArtifactError, ModelBundle, load_model_bundle
from src.reporting import (
    markdown_table,
    update_auto_section,
    utc_now_iso,
    write_json_atomic,
)
from src.schema import CANONICAL_FEATURES, LABEL_COLUMN
from src.scoring import (
    ScoringError,
    anomaly_scores,
    is_anomaly,
    score_stats,
    threshold_at_percentile,
)
from src.splitting import SplitError, time_split

logger = logging.getLogger("evaluate")

WEEKDAYS_TUE_FRI = ("tuesday", "wednesday", "thursday", "friday")


class EvaluationError(ValueError):
    """Evaluation cannot proceed or inputs are inconsistent."""


@dataclass
class EvaluationContext:
    config: Config
    bundle: ModelBundle
    metadata: dict[str, Any]
    taxonomy: Any
    model_path: Path
    metadata_path: Path
    context_settings: ContextSettings
    model_features: tuple[str, ...]


# ---------------------------------------------------------------------------
# Loading / scoring helpers
# ---------------------------------------------------------------------------


def load_context(config: Config, model_path: str | Path | None = None) -> EvaluationContext:
    models_dir = config.resolve_path("paths.models_dir")
    model_path = Path(model_path) if model_path else models_dir / "model.joblib"
    metadata_path = models_dir / "metadata.json"
    bundle = load_model_bundle(model_path)
    if not metadata_path.exists():
        raise EvaluationError(f"Model metadata not found: {metadata_path}")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if metadata.get("model_version") != bundle.model_version:
        raise EvaluationError(
            f"metadata model_version {metadata.get('model_version')!r} does not "
            f"match artifact {bundle.model_version!r}"
        )
    if list(metadata.get("feature_columns", [])) != list(bundle.feature_columns):
        raise EvaluationError(
            "metadata feature_columns do not match the model artifact"
        )
    context_settings = context_settings_from_config(config)
    model_features = model_feature_columns(context_settings)
    if tuple(model_features) != tuple(bundle.feature_columns):
        raise EvaluationError(
            "config context.enabled/window/features do not match the trained "
            "model feature list; retrain with this config"
        )
    if abs(float(metadata.get("threshold", float("nan"))) - bundle.threshold) > 1e-12:
        raise EvaluationError(
            "metadata threshold does not match the calibrated model artifact; "
            "rerun calibrate.py or re-export metadata"
        )
    return EvaluationContext(
        config=config,
        bundle=bundle,
        metadata=metadata,
        taxonomy=label_taxonomy_from_config(config),
        model_path=Path(model_path),
        metadata_path=metadata_path,
        context_settings=context_settings,
        model_features=tuple(model_features),
    )


def _enrich_with_context(
    frame: pd.DataFrame,
    ctx: EvaluationContext,
    *,
    source: str,
) -> pd.DataFrame:
    if not ctx.context_settings.enabled:
        return frame
    timestamps = parse_timestamp_column(
        frame,
        settings=timestamp_settings_from_config(ctx.config),
        source=source,
    )
    context = compute_context_features(
        frame, timestamps, ctx.context_settings, source=source
    )
    enriched = frame.copy()
    for column in context.columns:
        enriched[column] = context[column]
    return enriched


def _read_kwargs(config: Config) -> dict[str, Any]:
    return {
        "extra_aliases": extra_aliases_from_config(config),
        "ignored_columns": ignored_columns_from_config(config),
        "allow_extra_columns": bool(config.get("preprocessing.allow_extra_columns")),
    }


def score_labelled_frame(
    frame: pd.DataFrame,
    ctx: EvaluationContext,
    *,
    source: str,
) -> pd.DataFrame:
    """Classify labels, apply the shared preprocessor and score one frame."""
    classified = ctx.taxonomy.classify(frame[LABEL_COLUMN], source=source)
    enriched = _enrich_with_context(frame, ctx, source=source)
    X = ctx.bundle.preprocessor.transform(
        enriched.loc[:, list(ctx.model_features)], source=source
    )
    labels = classified.loc[X.index]
    scores = anomaly_scores(ctx.bundle.model, X)
    return pd.DataFrame(
        {
            "category": labels["category"].to_numpy(),
            "is_attack": (~labels["is_benign"].to_numpy(dtype=bool)),
            "score": scores,
        },
        index=X.index,
    )


def collect_cicids_test_scores(
    ctx: EvaluationContext, day_map
) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    """Score Tue–Fri once; keep only day/category/score per flow."""
    frames: list[pd.DataFrame] = []
    files: list[dict[str, Any]] = []
    read_kwargs = _read_kwargs(ctx.config)

    for day in WEEKDAYS_TUE_FRI:
        day_files = day_map.files_for(day)
        if not day_files:
            logger.warning("No files configured for %s; skipping", day)
            continue
        for path in day_files:
            frame = read_flow_csv(
                path,
                require_metadata=True,
                require_label=True,
                **read_kwargs,
            )
            relative = day_map.relative_path(path)
            scored = score_labelled_frame(frame, ctx, source=str(path))
            scored["day"] = day
            scored["file"] = relative
            frames.append(scored)
            files.append(
                {
                    "day": day,
                    "file": relative,
                    "rows": int(len(scored)),
                    "size_bytes": int(path.stat().st_size),
                }
            )
            logger.info(
                "Scored test file",
                extra={"day": day, "file": relative, "rows": len(scored)},
            )
            del frame

    if not frames:
        raise EvaluationError("No Tuesday–Friday test flows found")
    combined = pd.concat(frames, ignore_index=True)
    combined["day"] = combined["day"].astype("category")
    combined["file"] = combined["file"].astype("category")
    combined["category"] = combined["category"].astype("category")
    return combined, files


def monday_validation_scores(
    ctx: EvaluationContext, day_map
) -> tuple[np.ndarray, dict[str, Any]]:
    """Recreate the exact Monday chronological validation split used by train."""
    train_mode = str(ctx.metadata.get("train_mode", "A")).upper()
    if train_mode == "B":
        from src.train import load_prepared_training_flows

        frame, _prepared_files, _manifest, _manifest_sha = (
            load_prepared_training_flows(ctx.config)
        )
        benign = frame.reset_index(drop=True)
    else:
        files = day_map.files_for("monday")
        if not files:
            raise EvaluationError(
                "No Monday file configured; cannot report validation FPR"
            )
        read_kwargs = _read_kwargs(ctx.config)
        frames = [
            read_flow_csv(
                path,
                require_metadata=True,
                require_label=True,
                **read_kwargs,
            )
            for path in files
        ]
        frame = pd.concat(frames, ignore_index=True)
        classified = ctx.taxonomy.classify(
            frame[LABEL_COLUMN], source="Monday validation"
        )
        benign = frame.loc[
            classified["is_benign"].to_numpy(dtype=bool)
        ].reset_index(drop=True)
    benign = _enrich_with_context(benign, ctx, source="Monday validation")
    timestamps = parse_timestamp_column(
        benign,
        settings=timestamp_settings_from_config(ctx.config),
        source="Monday validation",
    )
    order = timestamps.sort_values(kind="mergesort").index.to_numpy()
    benign = benign.iloc[order].reset_index(drop=True)
    timestamps = timestamps.iloc[order].reset_index(drop=True)
    split = time_split(
        timestamps,
        float(ctx.config.get("split.validation_fraction")),
        source="Monday validation",
    )
    validation = benign.loc[split.validation_mask].reset_index(drop=True)
    X = ctx.bundle.preprocessor.transform(
        validation.loc[:, list(ctx.model_features)],
        source="Monday validation",
    )
    scores = anomaly_scores(ctx.bundle.model, X)
    predicted = is_anomaly(scores, ctx.bundle.threshold)
    info = {
        "flows": int(len(scores)),
        "false_positives": int(predicted.sum()),
        "fpr": float(predicted.mean()),
        "score_stats": score_stats(scores),
        "validation_start_utc": _iso(split.validation_start),
        "validation_end_utc": _iso(split.validation_end),
    }
    return scores, info


def _iso(value: Any) -> str:
    timestamp = pd.Timestamp(value)
    if timestamp.tzinfo is None:
        timestamp = timestamp.tz_localize("UTC")
    return timestamp.tz_convert("UTC").isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


def binary_metrics(
    y_true: Sequence[bool] | np.ndarray,
    y_pred: Sequence[bool] | np.ndarray,
) -> dict[str, Any]:
    truth = np.asarray(y_true, dtype=bool)
    predicted = np.asarray(y_pred, dtype=bool)
    if truth.shape != predicted.shape:
        raise EvaluationError("y_true and y_pred must have the same shape")
    tp = int(np.sum(truth & predicted))
    fp = int(np.sum(~truth & predicted))
    tn = int(np.sum(~truth & ~predicted))
    fn = int(np.sum(truth & ~predicted))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0.0
    )
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "attack_flows": tp + fn,
        "benign_flows": fp + tn,
        "flagged_flows": tp + fp,
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "fpr": float(fpr),
    }


def per_day_fpr(
    df: pd.DataFrame, threshold: float, expected_fpr: float
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for day in WEEKDAYS_TUE_FRI:
        subset = df[(df["day"] == day) & (~df["is_attack"])]
        if subset.empty:
            continue
        predicted = is_anomaly(subset["score"].to_numpy(), threshold)
        fp = int(predicted.sum())
        fpr = float(predicted.mean())
        result[day] = {
            "benign_flows": int(len(subset)),
            "false_positives": fp,
            "fpr": fpr,
            "expected_fpr": expected_fpr,
            "ratio_to_expected": fpr / expected_fpr if expected_fpr else None,
        }
    return result


def category_metrics(
    df: pd.DataFrame, threshold: float
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    benign = df[df["category"] == BENIGN_CATEGORY]
    for category in sorted(
        str(value) for value in df["category"].cat.categories
        if str(value) != BENIGN_CATEGORY
    ):
        subset = df[df["category"] == category]
        if subset.empty:
            continue
        predicted = is_anomaly(subset["score"].to_numpy(), threshold)
        recall = float(predicted.mean())
        versus_benign = pd.concat([subset, benign], ignore_index=True)
        y_true = versus_benign["is_attack"].to_numpy(dtype=bool)
        y_pred = is_anomaly(versus_benign["score"].to_numpy(), threshold)
        metrics = binary_metrics(y_true, y_pred)
        auc = _safe_auc(y_true, versus_benign["score"].to_numpy())
        result[category] = {
            "flows": int(len(subset)),
            "flagged": int(predicted.sum()),
            "recall": recall,
            "precision_vs_benign": metrics["precision"],
            "f1_vs_benign": metrics["f1"],
            "fpr_on_benign_subset": metrics["fpr"],
            "roc_auc_vs_benign": auc["roc_auc"],
            "pr_auc_vs_benign": auc["pr_auc"],
            "score_stats": score_stats(subset["score"].to_numpy()),
        }
    return result


def category_recalls(df: pd.DataFrame, threshold: float) -> dict[str, float]:
    """Cheap per-category recall for the P sensitivity grid (no AUC/stats)."""
    result: dict[str, float] = {}
    for category in sorted(
        str(value) for value in df["category"].cat.categories
        if str(value) != BENIGN_CATEGORY
    ):
        subset = df[df["category"] == category]
        if subset.empty:
            continue
        predicted = is_anomaly(subset["score"].to_numpy(), threshold)
        result[category] = float(predicted.mean())
    return result


def _safe_auc(y_true: np.ndarray, scores: np.ndarray) -> dict[str, float | None]:
    if len(np.unique(y_true)) < 2:
        return {"roc_auc": None, "pr_auc": None}
    return {
        "roc_auc": float(roc_auc_score(y_true, scores)),
        "pr_auc": float(average_precision_score(y_true, scores)),
    }


def sensitivity_analysis(
    ctx: EvaluationContext,
    test: pd.DataFrame,
    validation_scores: np.ndarray,
    expected_fpr: float,
) -> tuple[pd.DataFrame, list[str]]:
    configured = float(ctx.config.get("threshold.percentile"))
    percentiles = sorted(
        {
            float(value)
            for value in ctx.config.get("evaluation.p_percentiles")
        }
        | {configured}
    )
    y_true = test["is_attack"].to_numpy(dtype=bool)
    scores = test["score"].to_numpy(dtype="float64")
    rows: list[dict[str, Any]] = []
    warnings: list[str] = []
    for p in percentiles:
        threshold = threshold_at_percentile(validation_scores, p)
        predicted = is_anomaly(scores, threshold)
        overall = binary_metrics(y_true, predicted)
        row: dict[str, Any] = {
            "p": p,
            "threshold": threshold,
            "precision": overall["precision"],
            "recall": overall["recall"],
            "f1": overall["f1"],
            "fpr": overall["fpr"],
            "expected_fpr": expected_fpr,
        }
        for day, stats in per_day_fpr(test, threshold, expected_fpr).items():
            row[f"fpr_{day}"] = stats["fpr"]
        for category, recall in category_recalls(test, threshold).items():
            row[f"recall_{category}"] = recall
        rows.append(row)
    frame = pd.DataFrame(rows)
    if frame["threshold"].duplicated().all():
        warnings.append(
            "All P values produced the same threshold (validation scores may "
            "contain many identical values)"
        )
    return frame, warnings


# ---------------------------------------------------------------------------
# Plot
# ---------------------------------------------------------------------------

# Validated default categorical palette (dataviz skill, light surface).
_PALETTE = (
    "#257de0",
    "#f47230",
    "#00b894",
    "#f2a600",
    "#ee7fac",
    "#008a17",
    "#6a4ce2",
    "#ec4647",
)
_INK = "#191919"
_SECONDARY_INK = "#666666"
_GRID = "#e7e7e7"
_AXIS = "#c2c2c2"


def plot_fpr_recall_curve(
    curve: pd.DataFrame,
    category_counts: dict[str, int],
    configured_p: float,
    output_png: Path,
) -> Path:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    top_categories = [
        category
        for category, _count in sorted(
            category_counts.items(), key=lambda item: (-item[1], item[0])
        )
        if f"recall_{category}" in curve.columns
    ][: len(_PALETTE) - 1]

    figure, axis = plt.subplots(figsize=(9.4, 5.9), dpi=150)
    figure.patch.set_facecolor("#ffffff")
    axis.set_facecolor("#ffffff")

    axis.plot(
        curve["fpr"] * 100.0,
        curve["recall"] * 100.0,
        color=_INK,
        linewidth=2.6,
        marker="o",
        markersize=5,
        label="Overall",
        zorder=5,
    )
    for index, category in enumerate(top_categories):
        axis.plot(
            curve["fpr"] * 100.0,
            curve[f"recall_{category}"] * 100.0,
            color=_PALETTE[index],
            linewidth=2.0,
            marker="o",
            markersize=4,
            label=category,
        )

    configured = curve[np.isclose(curve["p"], configured_p)]
    if not configured.empty:
        point = configured.iloc[0]
        axis.scatter(
            [point["fpr"] * 100.0],
            [point["recall"] * 100.0],
            s=90,
            facecolors="none",
            edgecolors=_INK,
            linewidths=1.5,
            zorder=6,
        )
        axis.annotate(
            f"P={configured_p:g} (configured)",
            xy=(point["fpr"] * 100.0, point["recall"] * 100.0),
            xytext=(8, 12),
            textcoords="offset points",
            fontsize=8,
            color=_SECONDARY_INK,
        )

    axis.set_xlabel("False positive rate on benign test flows (%)", color=_SECONDARY_INK)
    axis.set_ylabel("Recall on attack flows (%)", color=_SECONDARY_INK)
    axis.xaxis.set_major_formatter(PercentFormatter())
    axis.yaxis.set_major_formatter(PercentFormatter())
    axis.set_ylim(-3, 103)
    axis.grid(True, color=_GRID, linewidth=0.8)
    axis.set_axisbelow(True)
    for spine in ("top", "right"):
        axis.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        axis.spines[spine].set_color(_AXIS)
    axis.tick_params(colors=_SECONDARY_INK, labelsize=8)
    axis.legend(
        frameon=False,
        fontsize=8,
        loc="upper center",
        bbox_to_anchor=(0.5, -0.16),
        ncol=4,
        labelcolor=_SECONDARY_INK,
    )
    figure.suptitle(
        "CICIDS2017 Tue–Fri — FPR/Recall sensitivity over P",
        x=0.06,
        ha="left",
        fontsize=12,
        color=_INK,
    )
    axis.set_title(
        "Sensitivity analysis only: P is fixed in config before evaluation and is NOT chosen from this curve.",
        loc="left",
        fontsize=8,
        color=_SECONDARY_INK,
        pad=10,
    )
    figure.tight_layout(rect=(0, 0.02, 1, 0.94))
    output_png.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(output_png, bbox_inches="tight", facecolor="#ffffff")
    plt.close(figure)
    return output_png


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


def _format_pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.3f}%"


def _markdown_cicids(result: dict[str, Any]) -> str:
    overall = result["overall"]
    days = result["per_day_fpr"]
    fpr_rows = []
    monday = result["monday_validation"]
    fpr_rows.append(
        [
            "Monday validation",
            f"{monday['flows']:,}",
            f"{monday['false_positives']:,}",
            _format_pct(monday["fpr"]),
            _format_pct(monday["expected_fpr"]),
        ]
    )
    for day, stats in days.items():
        fpr_rows.append(
            [
                day.capitalize(),
                f"{stats['benign_flows']:,}",
                f"{stats['false_positives']:,}",
                _format_pct(stats["fpr"]),
                _format_pct(stats["expected_fpr"]),
            ]
        )
    category_rows = []
    for category, stats in result["per_attack_category"].items():
        category_rows.append(
            [
                category,
                f"{stats['flows']:,}",
                f"{stats['flagged']:,}",
                _format_pct(stats["recall"]),
                _format_pct(stats["precision_vs_benign"]),
                f"{stats['f1_vs_benign']:.3f}",
                "n/a"
                if stats["roc_auc_vs_benign"] is None
                else f"{stats['roc_auc_vs_benign']:.3f}",
                "n/a"
                if stats["pr_auc_vs_benign"] is None
                else f"{stats['pr_auc_vs_benign']:.3f}",
            ]
        )
    warnings = result.get("warnings") or ["(none)"]
    return "\n\n".join(
        [
            f"**Run:** {result['generated_at_utc']} — model `{result['model_version']}`, "
            f"P={result['percentile']}, threshold=`{result['threshold']:.10f}`, "
            f"config `{result['config_hash'][:12]}…`",
            f"Data: {result['data']['n_flows']:,} flows "
            f"({result['data']['n_attack']:,} attack, "
            f"{result['data']['n_benign']:,} benign) from Tue–Fri; "
            f"train_mode={result['train_mode']}.",
            "**Overall (Tue–Fri):** "
            f"Precision={_format_pct(overall['precision'])}, "
            f"Recall={_format_pct(overall['recall'])}, "
            f"F1={overall['f1']:.4f}, FPR={_format_pct(overall['fpr'])}, "
            f"TP={overall['tp']:,}, FP={overall['fp']:,}, "
            f"TN={overall['tn']:,}, FN={overall['fn']:,}. "
            f"ROC-AUC={result['auc']['overall']['roc_auc']:.4f}, "
            f"PR-AUC={result['auc']['overall']['pr_auc']:.4f}.",
            "**Benign FPR per set** (expected `(100−P)% = "
            f"{_format_pct(result['expected_fpr'])})**:",
            markdown_table(
                ["Set", "Benign flows", "False positives", "FPR", "Expected FPR"],
                fpr_rows,
            ),
            "**Per attack category** (precision/F1/AUC are one-vs-benign; "
            "other attack types are excluded from that subset):",
            markdown_table(
                [
                    "Category",
                    "Flows",
                    "Flagged",
                    "Recall",
                    "Precision vs benign",
                    "F1 vs benign",
                    "ROC-AUC vs benign",
                    "PR-AUC vs benign",
                ],
                category_rows,
            ),
            "**WARNING:** " + "; ".join(warnings),
            "**Sensitivity curve:** `reports/fpr_recall_curve.csv`, "
            "`reports/fpr_recall_curve.png` — only an analysis; the configured "
            "threshold was not selected from it.",
        ]
    )


def update_report_notes(result: dict[str, Any], config: Config) -> None:
    report_path = config.root / "REPORT_NOTES.md"
    try:
        update_auto_section(report_path, "cicids", _markdown_cicids(result))
    except Exception as exc:  # report update must not hide evaluation results
        logger.warning("Could not update REPORT_NOTES.md: %s", exc)


# ---------------------------------------------------------------------------
# Main CICIDS evaluation
# ---------------------------------------------------------------------------


def evaluate_cicids(
    config: Config,
    *,
    model_path: str | Path | None = None,
    write_reports: bool = True,
) -> dict[str, Any]:
    ctx = load_context(config, model_path)
    day_map = load_day_map(
        config.resolve_path("paths.day_map"),
        config.resolve_path("paths.raw_dir"),
        require_exists=True,
    )
    ensure_project_dirs(config)

    test, files = collect_cicids_test_scores(ctx, day_map)
    validation_scores, monday_info = monday_validation_scores(ctx, day_map)

    threshold = float(ctx.bundle.threshold)
    percentile = float(ctx.bundle.percentile)
    expected_fpr = (100.0 - percentile) / 100.0
    y_true = test["is_attack"].to_numpy(dtype=bool)
    y_pred = is_anomaly(test["score"].to_numpy(dtype="float64"), threshold)
    overall = binary_metrics(y_true, y_pred)
    day_stats = per_day_fpr(test, threshold, expected_fpr)
    categories = category_metrics(test, threshold)
    auc = _safe_auc(y_true, test["score"].to_numpy(dtype="float64"))
    monday_info["expected_fpr"] = expected_fpr
    monday_info["ratio_to_expected"] = (
        monday_info["fpr"] / expected_fpr if expected_fpr else None
    )

    warnings: list[str] = []
    multiplier = float(config.get("evaluation.fpr_warning_multiplier"))
    if overall["fpr"] > expected_fpr * multiplier:
        warnings.append(
            f"Overall benign FPR {_format_pct(overall['fpr'])} exceeds "
            f"{multiplier:g}× the design target {_format_pct(expected_fpr)}"
        )
    for day, stats in day_stats.items():
        if stats["fpr"] > expected_fpr * multiplier:
            warnings.append(
                f"{day.capitalize()} benign FPR {_format_pct(stats['fpr'])} "
                f"exceeds {multiplier:g}× the design target "
                f"{_format_pct(expected_fpr)}"
            )
    if monday_info["fpr"] > expected_fpr * multiplier:
        warnings.append(
            f"Monday validation FPR {_format_pct(monday_info['fpr'])} exceeds "
            f"{multiplier:g}× the design target {_format_pct(expected_fpr)}"
        )
    low_recall = float(config.get("evaluation.low_recall_warning"))
    min_flows = int(config.get("evaluation.min_attack_flows_for_warning"))
    for category, stats in categories.items():
        if stats["flows"] >= min_flows and stats["recall"] < low_recall:
            warnings.append(
                f"Recall for {category} is {_format_pct(stats['recall'])} "
                f"(< {_format_pct(low_recall)}) on {stats['flows']:,} flows"
            )
    if ctx.metadata.get("train_mode") == "A":
        warnings.append(
            "train_mode=A: runtime flows are cut at ~60 s pcap boundaries; "
            "FPR distribution shift vs CICIDS is expected and quantified above."
        )

    curve, curve_warnings = sensitivity_analysis(
        ctx, test, validation_scores, expected_fpr
    )
    warnings.extend(curve_warnings)

    reports_dir = config.resolve_path("paths.reports_dir")
    curve_csv = reports_dir / "fpr_recall_curve.csv"
    curve_png = reports_dir / "fpr_recall_curve.png"
    curve.to_csv(curve_csv, index=False)
    category_counts = {
        category: stats["flows"] for category, stats in categories.items()
    }
    plot_fpr_recall_curve(
        curve, category_counts, percentile, curve_png
    )

    generated_at = utc_now_iso()
    result: dict[str, Any] = {
        "schema_version": 1,
        "dataset": "cicids",
        "generated_at_utc": generated_at,
        "config_hash": config.hash(),
        "training_config_hash": ctx.metadata.get("config_hash"),
        "model_version": ctx.bundle.model_version,
        "train_mode": ctx.metadata.get("train_mode"),
        "percentile": percentile,
        "threshold": threshold,
        "expected_fpr": expected_fpr,
        "source_timezone": config.get("dataset.source_timezone"),
        "data": {
            "days": list(WEEKDAYS_TUE_FRI),
            "files": files,
            "n_flows": int(len(test)),
            "n_attack": int(test["is_attack"].sum()),
            "n_benign": int((~test["is_attack"]).sum()),
        },
        "overall": overall,
        "auc": {"overall": auc, "by_category": {
            category: {
                "roc_auc": stats["roc_auc_vs_benign"],
                "pr_auc": stats["pr_auc_vs_benign"],
            }
            for category, stats in categories.items()
        }},
        "per_day_fpr": day_stats,
        "monday_validation": monday_info,
        "per_attack_category": categories,
        "sensitivity": {
            "note": (
                "Sensitivity analysis only. P is fixed in config before "
                "evaluation; this curve must not be used to choose P or the "
                "threshold."
            ),
            "configured_p": percentile,
            "p_values": [float(value) for value in curve["p"].tolist()],
            "csv": str(curve_csv.relative_to(config.root)),
            "png": str(curve_png.relative_to(config.root)),
        },
        "warnings": warnings,
        "model_path": str(ctx.model_path),
        "metadata_path": str(ctx.metadata_path),
    }

    if write_reports:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        report_path = reports_dir / f"evaluation_cicids_{stamp}.json"
        result["report_path"] = str(report_path)
        write_json_atomic(report_path, result)
        write_json_atomic(reports_dir / "evaluation_cicids_latest.json", result)
        update_report_notes(result, config)
        logger.info(
            "CICIDS evaluation written",
            extra={"report": str(report_path), "warnings": len(warnings)},
        )
    return result


# ---------------------------------------------------------------------------
# Testbed evaluation (expects calibrate.py split artifact)
# ---------------------------------------------------------------------------


def evaluate_testbed(
    config: Config,
    *,
    flows_path: str | Path | None = None,
    ground_truth_path: str | Path | None = None,
    split_path: str | Path | None = None,
    model_path: str | Path | None = None,
    write_reports: bool = True,
) -> dict[str, Any]:
    """Evaluate runtime testbed flows; see calibrate.py for the benign split."""
    from src.evaluate_testbed import evaluate_testbed as _evaluate

    return _evaluate(
        config,
        flows_path=flows_path,
        ground_truth_path=ground_truth_path,
        split_path=split_path,
        model_path=model_path,
        write_reports=write_reports,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument(
        "--dataset", choices=("cicids", "testbed", "windows"), default="cicids"
    )
    parser.add_argument("--model", default=None, help="Override models/model.joblib")
    parser.add_argument("--flows", default=None, help="Testbed flow CSV")
    parser.add_argument("--ground-truth", default=None, help="Testbed ground_truth.csv")
    parser.add_argument("--split", default=None, help="Benign split JSON from calibrate.py")
    parser.add_argument("--log-level", default="INFO")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.log_level)
    try:
        config = load_config(args.config)
        if args.dataset == "cicids":
            result = evaluate_cicids(config, model_path=args.model)
            print(_console_summary_cicids(result))
        elif args.dataset == "windows":
            from src.evaluate_windows import evaluate_windows
            from src.reporting import markdown_table

            result = evaluate_windows(config)
            print(
                f"Window FPR={result['overall']['fpr'] * 100:.3f}% "
                f"overall recall={result['overall']['recall'] * 100:.3f}%"
            )
            for category, stats in result["per_attack_category"].items():
                print(
                    f"  {category:15s} windows={stats['windows']:5d} "
                    f"recall={stats['recall'] * 100:.2f}%"
                )
        else:
            result = evaluate_testbed(
                config,
                flows_path=args.flows,
                ground_truth_path=args.ground_truth,
                split_path=args.split,
                model_path=args.model,
            )
            print(_console_summary_testbed(result))
    except (
        ConfigError,
        DayMapError,
        ManifestError,
        SchemaError,
        FeatureError,
        LabelError,
        ScoringError,
        SplitError,
        ModelArtifactError,
        EvaluationError,
        OSError,
    ) as exc:
        logger.error("Evaluation failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


def _console_summary_cicids(result: dict[str, Any]) -> str:
    overall = result["overall"]
    lines = [
        "=" * 78,
        f"CICIDS Tue-Fri evaluation - {result['generated_at_utc']}",
        f"model={result['model_version']}  P={result['percentile']}  "
        f"threshold={result['threshold']:.10f}",
        f"flows={result['data']['n_flows']:,} attack={result['data']['n_attack']:,} "
        f"benign={result['data']['n_benign']:,}",
        f"precision={overall['precision']:.4f} recall={overall['recall']:.4f} "
        f"f1={overall['f1']:.4f} fpr={overall['fpr']:.6f}",
        f"ROC-AUC={result['auc']['overall']['roc_auc']:.4f} "
        f"PR-AUC={result['auc']['overall']['pr_auc']:.4f}",
        "FPR by benign set:",
    ]
    monday = result["monday_validation"]
    lines.append(
        f"  Monday validation: {monday['fpr']:.6f} "
        f"({monday['false_positives']:,}/{monday['flows']:,})"
    )
    for day, stats in result["per_day_fpr"].items():
        lines.append(
            f"  {day:9s}: {stats['fpr']:.6f} "
            f"({stats['false_positives']:,}/{stats['benign_flows']:,})"
        )
    lines.append("Recall by attack category:")
    for category, stats in result["per_attack_category"].items():
        lines.append(
            f"  {category:14s}: {stats['recall']:.4f} "
            f"({stats['flagged']:,}/{stats['flows']:,})"
        )
    if result["warnings"]:
        lines.append("WARNINGS:")
        lines.extend(f"  - {warning}" for warning in result["warnings"])
    lines.append(
        f"Report: {result.get('report_path')} | curve: {result['sensitivity']['png']}"
    )
    lines.append("=" * 78)
    return "\n".join(lines)


def _console_summary_testbed(result: dict[str, Any]) -> str:
    overall = result["overall"]
    return "\n".join(
        [
            "=" * 78,
            f"Testbed evaluation - {result['generated_at_utc']}",
            f"model={result['model_version']} P={result['percentile']} "
            f"threshold={result['threshold']:.10f}",
            f"held-out benign FPR={overall['fpr']:.6f} "
            f"({result['heldout_benign']['false_positives']:,}/"
            f"{result['heldout_benign']['flows']:,})",
            f"precision={overall['precision']:.4f} recall={overall['recall']:.4f} "
            f"f1={overall['f1']:.4f}",
            f"ambiguous excluded={result['labeling']['ambiguous_flows']:,}",
            f"Report: {result.get('report_path')}",
            "=" * 78,
        ]
    )


if __name__ == "__main__":
    raise SystemExit(main())
