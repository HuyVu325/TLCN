"""Testbed evaluation with ``ground_truth.csv`` interval/IP labelling.

Ground truth columns (case-insensitive):
``start_time, end_time, attack_type, attacker_ip, target_ip``.

A flow is an attack when its IP pair matches an interval (either direction) and
its lifetime lies inside that interval.  Flows near an interval boundary (within
``evaluation.ambiguous_margin_seconds``) or spanning a boundary are labelled
*ambiguous* and excluded from every metric.  Benign flows from the calibration
period are also excluded; FPR is measured only on held-out benign flows.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
import pandas as pd

from src.calibrate import CalibrateError, load_split_artifact
from src.config import Config, ensure_project_dirs
from src.context_features import compute_context_features
from src.evaluate import (
    EvaluationContext,
    EvaluationError,
    _safe_auc,
    binary_metrics,
    load_context,
)
from src.features import (
    extra_aliases_from_config,
    flow_end_times,
    ignored_columns_from_config,
    parse_timestamp_column,
    read_flow_csv,
    runtime_timestamp_settings_from_config,
    ground_truth_timestamp_settings_from_config,
)
from src.reporting import markdown_table, update_auto_section, utc_now_iso, write_json_atomic
from src.schema import CANONICAL_FEATURES, LABEL_COLUMN
from src.scoring import anomaly_scores, is_anomaly, score_stats

logger = logging.getLogger("evaluate_testbed")

BENIGN = "BENIGN"
AMBIGUOUS = "AMBIGUOUS"

_REQUIRED_GT_COLUMNS = ("start_time", "end_time", "attack_type", "attacker_ip", "target_ip")


class TestbedEvaluationError(EvaluationError):
    """Testbed inputs/ground truth are invalid."""


@dataclass(frozen=True)
class GroundTruthInterval:
    start: pd.Timestamp
    end: pd.Timestamp
    attack_type: str
    attacker_ip: str
    target_ip: str


def _iso(value: Any) -> str:
    timestamp = pd.Timestamp(value)
    if timestamp.tzinfo is None:
        timestamp = timestamp.tz_localize("UTC")
    return timestamp.tz_convert("UTC").isoformat().replace("+00:00", "Z")


def _parse_gt_time(value: Any, settings: Any) -> pd.Timestamp:
    text = str(value).strip()
    if not text:
        raise TestbedEvaluationError("ground truth contains an empty timestamp")
    # Explicit offsets/Z are already absolute UTC; naive times follow source_timezone.
    if re.search(r"(?:Z|[+-]\d{2}:?\d{2})$", text, flags=re.IGNORECASE):
        parsed = pd.to_datetime(text, utc=True, errors="coerce")
    else:
        parsed_series = parse_timestamp_column(
            pd.DataFrame({"Timestamp": [text]}),
            settings=settings,
            source="ground truth",
        )
        parsed = parsed_series.iloc[0]
    if pd.isna(parsed):
        raise TestbedEvaluationError(f"cannot parse ground-truth timestamp {value!r}")
    timestamp = pd.Timestamp(parsed)
    if timestamp.tzinfo is None:
        timestamp = timestamp.tz_localize("UTC")
    return timestamp.tz_convert("UTC")


def _strip_columns(df: pd.DataFrame) -> pd.DataFrame:
    renamed = {}
    for column in df.columns:
        key = " ".join(str(column).replace("﻿", "").strip().split()).casefold()
        renamed[column] = key
    return df.rename(columns=renamed)


def load_ground_truth(
    path: str | Path,
    settings: Any,
    attack_mapping: Mapping[str, str] | None = None,
) -> list[GroundTruthInterval]:
    p = Path(path)
    if not p.is_file():
        raise TestbedEvaluationError(f"Ground truth CSV not found: {p}")
    try:
        df = _strip_columns(pd.read_csv(p, encoding="utf-8-sig", keep_default_na=False))
    except UnicodeDecodeError:
        df = _strip_columns(pd.read_csv(p, encoding="latin-1", keep_default_na=False))
    missing = [c for c in _REQUIRED_GT_COLUMNS if c not in df.columns]
    if missing:
        raise TestbedEvaluationError(
            f"ground truth is missing column(s): {', '.join(missing)}"
        )
    mapping = {
        str(key).strip().casefold(): str(value).strip()
        for key, value in (attack_mapping or {}).items()
    }
    intervals: list[GroundTruthInterval] = []
    for index, row in df.iterrows():
        start = _parse_gt_time(row["start_time"], settings)
        end = _parse_gt_time(row["end_time"], settings)
        if end <= start:
            raise TestbedEvaluationError(
                f"ground truth row {index + 1}: end_time must be after start_time"
            )
        attack_type = str(row["attack_type"]).strip()
        if not attack_type:
            raise TestbedEvaluationError(
                f"ground truth row {index + 1}: empty attack_type"
            )
        category = mapping.get(attack_type.casefold(), attack_type)
        intervals.append(
            GroundTruthInterval(
                start=start,
                end=end,
                attack_type=category,
                attacker_ip=str(row["attacker_ip"]).strip(),
                target_ip=str(row["target_ip"]).strip(),
            )
        )
    intervals.sort(key=lambda interval: interval.start)
    return intervals


def _ip_matches(
    src: str, dst: str, interval: GroundTruthInterval
) -> bool:
    attacker = interval.attacker_ip
    target = interval.target_ip
    wildcard = {"", "*", "any"}
    attacker_ok = attacker.casefold() in wildcard or src == attacker
    target_ok = target.casefold() in wildcard or dst == target
    if attacker_ok and target_ok:
        return True
    reverse_attacker_ok = attacker.casefold() in wildcard or dst == attacker
    reverse_target_ok = target.casefold() in wildcard or src == target
    return reverse_attacker_ok and reverse_target_ok


def _near_boundary(
    start: pd.Timestamp, end: pd.Timestamp, intervals: Sequence[GroundTruthInterval], margin_s: float
) -> bool:
    for interval in intervals:
        for boundary in (interval.start, interval.end):
            if abs((start - boundary).total_seconds()) <= margin_s:
                return True
            if abs((end - boundary).total_seconds()) <= margin_s:
                return True
    return False


def label_flows(
    flows: pd.DataFrame,
    intervals: Sequence[GroundTruthInterval],
    *,
    margin_seconds: float,
) -> pd.DataFrame:
    """Return per-flow ``label`` (BENIGN/attack category/AMBIGUOUS) and reason."""
    labels: list[str] = []
    reasons: list[str] = []
    for row in flows.itertuples(index=False):
        start = pd.Timestamp(row.flow_start)
        end = pd.Timestamp(row.flow_end)
        src = str(row.src_ip)
        dst = str(row.dst_ip)
        matched = [
            interval
            for interval in intervals
            if _ip_matches(src, dst, interval)
            and start <= interval.end
            and end >= interval.start
        ]
        near = _near_boundary(start, end, intervals, margin_seconds)
        if near:
            labels.append(AMBIGUOUS)
            reasons.append("near_ground_truth_boundary")
            continue
        if not matched:
            labels.append(BENIGN)
            reasons.append("no_interval_match")
            continue
        categories = {interval.attack_type for interval in matched}
        if len(categories) > 1:
            labels.append(AMBIGUOUS)
            reasons.append("conflicting_attack_types")
            continue
        containing = [
            interval
            for interval in matched
            if start >= interval.start and end <= interval.end
        ]
        if not containing:
            labels.append(AMBIGUOUS)
            reasons.append("starts_or_ends_outside_interval")
            continue
        labels.append(containing[0].attack_type)
        reasons.append("inside_interval_and_ip_match")
    return pd.DataFrame(
        {"label": labels, "label_reason": reasons}, index=flows.index
    )


def _score_testbed_flows(
    ctx: EvaluationContext, flows_path: Path
) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    frame = read_flow_csv(
        flows_path,
        extra_aliases=extra_aliases_from_config(ctx.config),
        ignored_columns=ignored_columns_from_config(ctx.config),
        require_metadata=True,
        require_label=False,
        allow_extra_columns=bool(ctx.config.get("preprocessing.allow_extra_columns")),
    )
    all_timestamps = parse_timestamp_column(
        frame,
        settings=runtime_timestamp_settings_from_config(ctx.config),
        source=str(flows_path),
    )
    working = frame
    if ctx.context_settings.enabled:
        context = compute_context_features(
            frame, all_timestamps, ctx.context_settings, source=str(flows_path)
        )
        working = frame.copy()
        for column in context.columns:
            working[column] = context[column]
    X = ctx.bundle.preprocessor.transform(
        working.loc[:, list(ctx.model_features)], source=str(flows_path)
    )
    meta = working.loc[X.index].copy()
    timestamps = all_timestamps.loc[X.index]
    duration = pd.to_numeric(meta["Flow Duration"], errors="coerce")
    valid = (
        timestamps.notna().to_numpy(dtype=bool)
        & duration.notna().to_numpy(dtype=bool)
        & (duration.to_numpy(dtype="float64") >= 0)
        & meta["Src IP"].notna().to_numpy(dtype=bool)
        & meta["Dst IP"].notna().to_numpy(dtype=bool)
    )
    if not valid.any():
        raise TestbedEvaluationError("No valid testbed flow rows after timestamp validation")
    meta = meta.loc[valid].reset_index(drop=True)
    X = X.loc[valid].reset_index(drop=True)
    timestamps = timestamps.loc[valid].reset_index(drop=True)
    durations = duration.loc[valid].reset_index(drop=True)
    ends = flow_end_times(timestamps, durations, source=str(flows_path))
    scores = anomaly_scores(ctx.bundle.model, X)
    result = pd.DataFrame(
        {
            "flow_start": timestamps.to_numpy(),
            "flow_end": ends.to_numpy(),
            "src_ip": meta["Src IP"].astype(str).to_numpy(),
            "dst_ip": meta["Dst IP"].astype(str).to_numpy(),
            "score": scores,
        }
    )
    files = [
        {
            "file": flows_path.name,
            "rows": int(len(result)),
            "size_bytes": int(flows_path.stat().st_size),
        }
    ]
    return result, files


def _testbed_markdown(result: Mapping[str, Any]) -> str:
    overall = result["overall"]
    held = result["heldout_benign"]
    labeling = result["labeling"]
    rows = []
    for category, stats in result["per_attack_category"].items():
        rows.append(
            [
                category,
                stats["flows"],
                stats["flagged"],
                f"{stats['recall'] * 100:.3f}%",
                f"{stats['precision_vs_benign'] * 100:.3f}%",
                f"{stats['f1_vs_benign']:.3f}",
            ]
        )
    warnings = result.get("warnings") or ["(none)"]
    return "\n\n".join(
        [
            f"**Run:** {result['generated_at_utc']} — model `{result['model_version']}`, "
            f"P={result['percentile']}, threshold=`{result['threshold']:.10f}`, "
            f"config `{result['config_hash'][:12]}…`",
            f"Testbed window: flow_start ≥ split cutoff ({result['split']['cutoff_utc']}). "
            f"Ambiguous flows excluded: {labeling['ambiguous_flows']:,} "
            f"(window: {labeling['ambiguous_in_window']:,}); "
            f"calibrate-period flows excluded: {labeling['calibrate_flows_excluded']:,}.",
            "**Held-out benign FPR:** "
            f"{held['fpr'] * 100:.3f}% ({held['false_positives']:,}/{held['flows']:,}); "
            f"expected (100−P)% = {result['expected_fpr'] * 100:.3f}%.",
            "**Overall (held-out window):** "
            f"Precision={overall['precision'] * 100:.3f}%, "
            f"Recall={overall['recall'] * 100:.3f}%, F1={overall['f1']:.4f}, "
            f"FPR={overall['fpr'] * 100:.3f}%.",
            "**Per attack category:**",
            markdown_table(
                ["Category", "Flows", "Flagged", "Recall", "Precision vs benign", "F1 vs benign"],
                rows,
            ) if rows else "(no attack flows in the held-out window)",
            "**WARNING:** " + "; ".join(warnings),
        ]
    )


def evaluate_testbed(
    config: Config,
    *,
    flows_path: str | Path | None = None,
    ground_truth_path: str | Path | None = None,
    split_path: str | Path | None = None,
    model_path: str | Path | None = None,
    write_reports: bool = True,
) -> dict[str, Any]:
    ensure_project_dirs(config)
    ctx = load_context(config, model_path)
    flows_path = Path(flows_path) if flows_path else config.resolve_path("paths.testbed_flows")
    gt_path = (
        Path(ground_truth_path)
        if ground_truth_path
        else config.resolve_path("paths.testbed_ground_truth")
    )
    try:
        split = load_split_artifact(config, split_path)
    except CalibrateError as exc:
        raise TestbedEvaluationError(str(exc)) from exc
    if not flows_path.is_file():
        raise TestbedEvaluationError(
            f"Testbed flows CSV not found: {flows_path}. Put the runtime CSV at "
            f"paths.testbed_flows or pass --flows."
        )
    if not gt_path.is_file():
        raise TestbedEvaluationError(
            f"Ground truth CSV not found: {gt_path}. Put it at "
            f"paths.testbed_ground_truth or pass --ground-truth."
        )
    if split.get("overlap") is True:
        raise TestbedEvaluationError("Split artifact reports overlapping periods")

    runtime_settings = runtime_timestamp_settings_from_config(config)
    settings = ground_truth_timestamp_settings_from_config(config)
    intervals = load_ground_truth(
        gt_path, settings, config.get("testbed.attack_type_mapping", {}) or {}
    )
    flows, files = _score_testbed_flows(ctx, flows_path)
    cutoff = pd.Timestamp(str(split["cutoff_utc"]))
    if cutoff.tzinfo is None:
        cutoff = cutoff.tz_localize("UTC")
    cutoff = cutoff.tz_convert("UTC")

    margin = float(config.get("evaluation.ambiguous_margin_seconds"))
    labelled = label_flows(flows, intervals, margin_seconds=margin)
    flows = pd.concat([flows, labelled], axis=1)
    flows["in_window"] = flows["flow_start"] >= cutoff
    flows["is_attack"] = ~flows["label"].isin([BENIGN, AMBIGUOUS])

    all_ambiguous = int((flows["label"] == AMBIGUOUS).sum())
    window = flows[flows["in_window"]].copy()
    window_ambiguous = int((window["label"] == AMBIGUOUS).sum())
    calibrate_excluded = int((~flows["in_window"]).sum())
    evaluable = window[window["label"] != AMBIGUOUS].copy()
    heldout = evaluable[evaluable["label"] == BENIGN]
    if heldout.empty:
        raise TestbedEvaluationError(
            "No held-out benign flows in the evaluation window; cannot measure FPR"
        )

    threshold = float(ctx.bundle.threshold)
    predicted = is_anomaly(evaluable["score"].to_numpy(dtype="float64"), threshold)
    overall = binary_metrics(evaluable["is_attack"].to_numpy(dtype=bool), predicted)
    held_pred = is_anomaly(heldout["score"].to_numpy(dtype="float64"), threshold)
    heldout_info = {
        "flows": int(len(heldout)),
        "false_positives": int(held_pred.sum()),
        "fpr": float(held_pred.mean()),
        "expected_fpr": (100.0 - float(ctx.bundle.percentile)) / 100.0,
    }

    categories: dict[str, dict[str, Any]] = {}
    for category in sorted(
        value for value in evaluable["label"].unique() if value not in {BENIGN, AMBIGUOUS}
    ):
        subset = evaluable[evaluable["label"] == category]
        pred = is_anomaly(subset["score"].to_numpy(dtype="float64"), threshold)
        versus_benign = pd.concat([subset, heldout], ignore_index=True)
        y_true = versus_benign["is_attack"].to_numpy(dtype=bool)
        metrics = binary_metrics(
            y_true,
            is_anomaly(versus_benign["score"].to_numpy(dtype="float64"), threshold),
        )
        auc = _safe_auc(y_true, versus_benign["score"].to_numpy(dtype="float64"))
        categories[category] = {
            "flows": int(len(subset)),
            "flagged": int(pred.sum()),
            "recall": float(pred.mean()),
            "precision_vs_benign": metrics["precision"],
            "f1_vs_benign": metrics["f1"],
            "roc_auc_vs_benign": auc["roc_auc"],
            "pr_auc_vs_benign": auc["pr_auc"],
            "score_stats": score_stats(subset["score"].to_numpy()),
        }

    overall_auc = _safe_auc(
        evaluable["is_attack"].to_numpy(dtype=bool),
        evaluable["score"].to_numpy(dtype="float64"),
    )
    expected_fpr = heldout_info["expected_fpr"]
    warnings: list[str] = []
    multiplier = float(config.get("evaluation.fpr_warning_multiplier"))
    if heldout_info["fpr"] > expected_fpr * multiplier:
        warnings.append(
            f"Held-out benign FPR {heldout_info['fpr'] * 100:.3f}% exceeds "
            f"{multiplier:g}× the design target {expected_fpr * 100:.3f}%"
        )
    low_recall = float(config.get("evaluation.low_recall_warning"))
    min_flows = int(config.get("evaluation.min_attack_flows_for_warning"))
    for category, stats in categories.items():
        if stats["flows"] >= min_flows and stats["recall"] < low_recall:
            warnings.append(
                f"Recall for {category} is {stats['recall'] * 100:.3f}% "
                f"(< {low_recall * 100:.3f}%) on {stats['flows']:,} flows"
            )
    if all_ambiguous and all_ambiguous / len(flows) > 0.05:
        warnings.append(
            f"{all_ambiguous:,}/{len(flows):,} testbed flows were ambiguous and "
            f"excluded; inspect ground-truth boundaries"
        )

    generated_at = utc_now_iso()
    reports_dir = config.resolve_path("paths.reports_dir")
    report_path = reports_dir / (
        "evaluation_testbed_"
        + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + ".json"
    )
    result: dict[str, Any] = {
        "schema_version": 1,
        "dataset": "testbed",
        "generated_at_utc": generated_at,
        "config_hash": config.hash(),
        "training_config_hash": ctx.metadata.get("config_hash"),
        "model_version": ctx.bundle.model_version,
        "percentile": float(ctx.bundle.percentile),
        "threshold": threshold,
        "expected_fpr": expected_fpr,
        "source_timezone": config.get("dataset.source_timezone"),
        "data": {
            "files": files,
            "n_flows": int(len(flows)),
            "n_window": int(len(window)),
            "n_evaluated": int(len(evaluable)),
            "n_attack": int(evaluable["is_attack"].sum()),
            "n_benign_heldout": int(len(heldout)),
        },
        "split": {
            "artifact": str(split_path) if split_path else "paths.testbed_split",
            "cutoff_utc": _iso(cutoff),
            "calibration_fraction_requested": split.get("calibration_fraction_requested"),
            "calibration": split.get("calibration"),
            "held_out": split.get("held_out"),
        },
        "ground_truth": {
            "file": str(gt_path),
            "intervals": len(intervals),
            "attack_types": sorted({interval.attack_type for interval in intervals}),
        },
        "labeling": {
            "ambiguous_flows": all_ambiguous,
            "ambiguous_in_window": window_ambiguous,
            "calibrate_flows_excluded": calibrate_excluded,
            "margin_seconds": margin,
            "runtime_timezone": runtime_settings.source_timezone,
            "ground_truth_timezone": settings.source_timezone,
            "method": "interval + either-direction IP match; boundary margin -> AMBIGUOUS",
        },
        "heldout_benign": heldout_info,
        "overall": overall,
        "auc": {"overall": overall_auc, "by_category": {
            category: {
                "roc_auc": stats["roc_auc_vs_benign"],
                "pr_auc": stats["pr_auc_vs_benign"],
            }
            for category, stats in categories.items()
        }},
        "per_attack_category": categories,
        "warnings": warnings,
        "model_path": str(ctx.model_path),
        "metadata_path": str(ctx.metadata_path),
        "report_path": str(report_path),
    }
    if write_reports:
        write_json_atomic(report_path, result)
        write_json_atomic(reports_dir / "evaluation_testbed_latest.json", result)
        try:
            update_auto_section(
                config.root / "REPORT_NOTES.md", "testbed", _testbed_markdown(result)
            )
        except Exception as exc:
            logger.warning("Could not update REPORT_NOTES.md: %s", exc)
        logger.info("Testbed evaluation written", extra={"report": str(report_path)})
    return result
