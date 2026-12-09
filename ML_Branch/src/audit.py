"""Read-only audit: is the trained model methodologically consistent?

This answers "đã làm chuẩn chưa" for the *process*:

* metadata matches the artifact (feature order, medians, threshold);
* training used Monday-only benign data and verified raw hashes;
* the chronological split is still reproducible from config;
* the stored training threshold equals percentile(P) of Monday validation;
* if testbed calibration exists, the current threshold matches its history;
* the latest evaluation reports refer to this exact model/threshold/config.

It does NOT claim the detector performs well.  Performance is reported
separately by ``evaluate.py`` and ``REPORT_NOTES.md``.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd

from src.config import Config
from src.context_features import (
    compute_context_features,
    context_settings_from_config,
    model_feature_columns,
)
from src.daymap import load_day_map
from src.features import parse_timestamp_column, timestamp_settings_from_config
from src.manifest import load_manifest
from src.model_io import ModelBundle, load_model_bundle
from src.scoring import anomaly_scores, score_stats, threshold_at_percentile
from src.schema import CANONICAL_FEATURES
from src.train import (
    _dataset_hash,
    _utc_iso,
    chronological_split,
    filter_benign_monday,
    load_monday_flows,
    load_prepared_training_flows,
)
from src.window_model import (
    WindowModelError,
    load_window_bundle,
    window_settings_from_config,
)


@dataclass(frozen=True)
class AuditCheck:
    name: str
    ok: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


def _check(name: str, ok: bool, detail: str = "") -> AuditCheck:
    return AuditCheck(name=name, ok=bool(ok), detail=detail)


def _close(first: float, second: float, tolerance: float = 1e-9) -> bool:
    return math.isclose(float(first), float(second), rel_tol=tolerance, abs_tol=tolerance)


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _same_iso(first: Any, second: Any) -> bool:
    return _utc_iso(first) == _utc_iso(second)


def audit_model(config: Config) -> list[AuditCheck]:
    """Run all consistency checks; returns a list of PASS/FAIL results."""
    checks: list[AuditCheck] = []
    models_dir = config.resolve_path("paths.models_dir")
    model_path = models_dir / "model.joblib"
    metadata_path = models_dir / "metadata.json"

    checks.append(
        _check("model artifact exists", model_path.is_file(), str(model_path))
    )
    checks.append(
        _check("metadata exists", metadata_path.is_file(), str(metadata_path))
    )
    if not model_path.is_file() or not metadata_path.is_file():
        return checks

    bundle: ModelBundle = load_model_bundle(model_path)
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

    checks.append(
        _check(
            "metadata/model_version match",
            metadata.get("model_version") == bundle.model_version,
            f"metadata={metadata.get('model_version')!r}, artifact={bundle.model_version!r}",
        )
    )
    context_settings = context_settings_from_config(config)
    model_features = model_feature_columns(context_settings)
    checks.append(
        _check(
            "feature list matches config (base[, context])",
            list(metadata.get("feature_columns", [])) == list(model_features)
            and list(bundle.feature_columns) == list(model_features),
            f"config={len(model_features)}, "
            f"metadata={len(metadata.get('feature_columns', []))}, "
            f"artifact={len(bundle.feature_columns)}",
        )
    )
    metadata_context = metadata.get("context", {})
    checks.append(
        _check(
            "context settings match metadata",
            bool(metadata_context.get("enabled", False)) == context_settings.enabled
            and int(metadata_context.get("window_seconds", -1))
            == context_settings.window_seconds
            and metadata_context.get("group_by") == context_settings.group_by
            and list(metadata_context.get("features", []))
            == list(context_settings.selected_features()),
            f"metadata={metadata_context}, config enabled={context_settings.enabled}",
        )
    )
    medians = metadata.get("preprocessing", {}).get("medians", {})
    checks.append(
        _check(
            "preprocessing medians complete",
            set(medians) == set(model_features)
            and len(bundle.preprocessor.medians) == len(model_features)
            and all(
                _close(medians[feature], bundle.preprocessor.medians[feature])
                for feature in model_features
            ),
            f"metadata={len(medians)}, artifact={len(bundle.preprocessor.medians)}",
        )
    )
    checks.append(
        _check(
            "config hash matches metadata",
            metadata.get("config_hash") == config.hash(),
            f"metadata={str(metadata.get('config_hash'))[:12]}…, "
            f"current={config.hash()[:12]}…",
        )
    )
    checks.append(
        _check(
            "training policy: Monday + benign_only",
            metadata.get("train_day") == "monday"
            and bool(config.get("train.benign_only", True))
            and str(metadata.get("train_mode", "")).upper() in {"A", "B"},
            f"train_day={metadata.get('train_day')!r}, "
            f"train_mode={metadata.get('train_mode')!r}",
        )
    )

    # -- re-load exactly the training data ---------------------------------
    train_mode = str(metadata.get("train_mode", "A")).upper()
    try:
        if train_mode == "A":
            day_map = load_day_map(
                config.resolve_path("paths.day_map"),
                config.resolve_path("paths.raw_dir"),
                require_exists=True,
            )
            manifest = load_manifest(config.resolve_path("paths.manifest"))
            frame, files = load_monday_flows(config, day_map, manifest)
            expected_files = [
                day_map.relative_path(path) for path in day_map.files_for("monday")
            ]
            manifest_sha = manifest.sha256
            manifest_path = config.resolve_path("paths.manifest")
        else:
            frame, files, manifest_path, manifest_sha = load_prepared_training_flows(
                config
            )
            expected_files = [entry["file"] for entry in files]
    except Exception as exc:
        checks.append(
            _check("training data can be re-loaded/verified", False, str(exc))
        )
        return checks

    metadata_files = [entry["file"] for entry in metadata.get("data", {}).get("files", [])]
    checks.append(
        _check(
            "training source files match metadata",
            metadata_files == expected_files,
            f"metadata={metadata_files}, actual={expected_files}",
        )
    )
    if train_mode == "A":
        checks.append(
            _check(
                "training reads Monday files only",
                all(Path(name).name.lower().startswith("monday") for name in expected_files),
                str(expected_files),
            )
        )
    checks.append(
        _check(
            "dataset hash matches metadata",
            metadata.get("data", {}).get("dataset_hash") == _dataset_hash(files),
            "recomputed SHA-256 over training file hashes",
        )
    )
    checks.append(
        _check(
            "manifest hash matches metadata",
            metadata.get("data", {}).get("manifest_sha256") == manifest_sha,
            f"manifest={manifest_path}",
        )
    )

    benign, label_counts, excluded = filter_benign_monday(config, frame)
    checks.append(
        _check(
            "Monday has only benign flows",
            excluded == {}
            and metadata.get("counts", {}).get("excluded_non_benign", -1)
            == sum(excluded.values()),
            f"excluded={excluded}",
        )
    )
    checks.append(
        _check(
            "benign/training row counts match metadata",
            metadata.get("counts", {}).get("benign_rows") == len(benign)
            and metadata.get("counts", {}).get("rows_read") == len(frame),
            f"rows_read={len(frame)}, benign={len(benign)}",
        )
    )

    # -- split + scores ----------------------------------------------------
    try:
        if context_settings.enabled:
            timestamps = parse_timestamp_column(
                benign,
                settings=timestamp_settings_from_config(config),
                source="audit Monday context",
            )
            context = compute_context_features(
                benign, timestamps, context_settings, source="audit Monday context"
            )
            benign = pd.concat(
                [benign.reset_index(drop=True), context.reset_index(drop=True)],
                axis=1,
            )
        train_frame, validation_frame, split = chronological_split(benign, config)
    except Exception as exc:
        checks.append(_check("chronological split reproducible", False, str(exc)))
        return checks

    stored_time = metadata.get("time_split", {})
    stored_counts = metadata.get("counts", {})
    checks.append(
        _check(
            "chronological split matches metadata",
            stored_counts.get("train_rows_requested", -1) == split.n_train
            and stored_counts.get("validation_rows_requested", -1) == split.n_validation
            and _same_iso(stored_time.get("cutoff_utc"), split.cutoff_utc)
            and _same_iso(stored_time.get("train_start_utc"), split.train_start)
            and _same_iso(stored_time.get("train_end_utc"), split.train_end)
            and _same_iso(
                stored_time.get("validation_start_utc"), split.validation_start
            )
            and _same_iso(stored_time.get("validation_end_utc"), split.validation_end),
            f"train={split.n_train}, val={split.n_validation}, "
            f"cutoff={_utc_iso(split.cutoff_utc)}",
        )
    )

    X_validation = bundle.preprocessor.transform(
        validation_frame.loc[:, list(model_features)],
        source="audit Monday validation",
    )
    validation_scores = anomaly_scores(bundle.model, X_validation)
    recomputed_stats = score_stats(validation_scores)
    stored_stats = metadata.get("score_stats", {}).get("validation", {})
    stats_ok = all(
        _close(stored_stats.get(key, float("nan")), recomputed_stats[key])
        for key in ("min", "median", "p95", "p99", "max")
    )
    checks.append(
        _check(
            "validation score distribution reproducible",
            stats_ok,
            f"recomputed={recomputed_stats}",
        )
    )

    history = list(metadata.get("threshold_history", []))
    if history:
        original_threshold = float(history[0]["previous_threshold"])
        latest_threshold = float(history[-1]["new_threshold"])
        percentiles = [float(history[0].get("previous_percentile", metadata.get("percentile", 99.0)))]
    else:
        original_threshold = float(bundle.threshold)
        latest_threshold = float(bundle.threshold)
        percentiles = [float(metadata.get("percentile", bundle.percentile))]
    expected_training_threshold = threshold_at_percentile(
        validation_scores, percentiles[0]
    )
    checks.append(
        _check(
            "training threshold = percentile(P) of Monday validation",
            _close(original_threshold, expected_training_threshold, 1e-9),
            f"stored={original_threshold:.12f}, "
            f"recomputed={expected_training_threshold:.12f}, P={percentiles[0]}",
        )
    )
    checks.append(
        _check(
            "current threshold matches metadata/artifact",
            _close(bundle.threshold, float(metadata.get("threshold", float("nan"))))
            and _close(bundle.threshold, latest_threshold),
            f"artifact={bundle.threshold:.12f}, "
            f"metadata={metadata.get('threshold')}, latest_history={latest_threshold:.12f}",
        )
    )
    anomaly_rate = float(np.mean(validation_scores > original_threshold))
    checks.append(
        _check(
            "validation anomaly rate reproducible",
            _close(anomaly_rate, float(metadata.get("validation_anomaly_rate", -1))),
            f"recomputed={anomaly_rate:.8f}, "
            f"metadata={metadata.get('validation_anomaly_rate')}",
        )
    )
    checks.append(
        _check(
            "score sign is anomaly_score = -score_samples",
            np.allclose(
                validation_scores,
                -bundle.model.score_samples(X_validation),
            ),
            "shared scoring.scoring contract",
        )
    )

    # -- reports -----------------------------------------------------------
    reports_dir = config.resolve_path("paths.reports_dir")
    evaluation = _load_json(reports_dir / "evaluation_cicids_latest.json")
    if evaluation is None:
        checks.append(
            _check(
                "latest CICIDS evaluation exists",
                False,
                "reports/evaluation_cicids_latest.json not found; run evaluate.py",
            )
        )
    else:
        matches = (
            evaluation.get("model_version") == bundle.model_version
            and _close(evaluation.get("threshold", -1), bundle.threshold)
            and evaluation.get("config_hash") == config.hash()
        )
        checks.append(
            _check(
                "latest CICIDS evaluation matches this model/config",
                matches,
                f"eval model={evaluation.get('model_version')!r}, "
                f"threshold={evaluation.get('threshold')}, "
                f"config={str(evaluation.get('config_hash'))[:12]}…",
            )
        )
        checks.append(
            _check(
                "sensitivity curve is labelled as non-selection",
                "not be used to choose" in str(
                    evaluation.get("sensitivity", {}).get("note", "")
                ),
                str(evaluation.get("sensitivity", {}).get("note")),
            )
        )

    testbed = _load_json(reports_dir / "evaluation_testbed_latest.json")
    if testbed is not None:
        checks.append(
            _check(
                "latest testbed evaluation matches this model/config",
                testbed.get("model_version") == bundle.model_version
                and _close(testbed.get("threshold", -1), bundle.threshold)
                and testbed.get("config_hash") == config.hash(),
                f"testbed model={testbed.get('model_version')!r}",
            )
        )

    # -- window-level detector --------------------------------------------
    window_settings = window_settings_from_config(config)
    window_model_path = config.resolve_path("paths.models_dir") / "window_model.joblib"
    window_metadata_path = config.resolve_path("paths.models_dir") / "window_metadata.json"
    metadata_window = metadata.get("window_model", {})
    if window_settings.enabled:
        checks.append(
            _check(
                "window model artifacts exist",
                window_model_path.is_file() and window_metadata_path.is_file(),
                f"{window_model_path}, {window_metadata_path}",
            )
        )
        if window_model_path.is_file() and window_metadata_path.is_file():
            try:
                window_bundle = load_window_bundle(window_model_path)
                window_meta = json.loads(
                    window_metadata_path.read_text(encoding="utf-8")
                )
                checks.append(
                    _check(
                        "window model metadata/artifact/config match",
                        window_meta.get("model_version") == window_bundle.model_version
                        and window_meta.get("config_hash") == config.hash()
                        and window_meta.get("context", {}).get("window_seconds")
                        == context_settings.window_seconds
                        and window_bundle.volume_percentile
                        == window_settings.volume_percentile
                        and window_bundle.service_percentile
                        == window_settings.service_percentile,
                        f"model={window_meta.get('model_version')!r}, "
                        f"thresholds={window_bundle.volume_threshold:.10f}/"
                        f"{window_bundle.service_threshold:.10f}",
                    )
                )
                checks.append(
                    _check(
                        "main metadata references window model",
                        metadata_window.get("enabled") is True
                        and metadata_window.get("model_version")
                        == window_bundle.model_version
                        and _close(
                            metadata_window.get("volume_threshold", -1),
                            window_bundle.volume_threshold,
                        )
                        and _close(
                            metadata_window.get("service_threshold", -1),
                            window_bundle.service_threshold,
                        ),
                        f"main metadata={metadata_window.get('model_version')!r}",
                    )
                )
            except (WindowModelError, OSError, json.JSONDecodeError) as exc:
                checks.append(
                    _check("window model metadata/artifact/config match", False, str(exc))
                )
        window_eval = _load_json(reports_dir / "evaluation_windows_latest.json")
        if window_eval is not None:
            checks.append(
                _check(
                    "latest window evaluation matches window model/config",
                    window_eval.get("model_version") == metadata_window.get(
                        "model_version"
                    )
                    and window_eval.get("config_hash") == config.hash(),
                    f"window eval model={window_eval.get('model_version')!r}",
                )
            )
    else:
        checks.append(
            _check(
                "window model disabled consistently",
                metadata_window.get("enabled") in {False, None},
                f"main metadata enabled={metadata_window.get('enabled')}",
            )
        )

    return checks


def format_audit(checks: Sequence[AuditCheck]) -> str:
    lines = []
    for check in checks:
        mark = "PASS" if check.ok else "FAIL"
        lines.append(f"[{mark}] {check.name}: {check.detail}")
    passed = sum(1 for check in checks if check.ok)
    lines.append("")
    lines.append(f"{passed}/{len(checks)} checks passed")
    if passed == len(checks):
        lines.append(
            "Kết luận: model/artifact/report NHẤT QUÁN về mặt quy trình. "
            "Đây không phải cam kết chất lượng phát hiện; xem FPR/recall trong REPORT_NOTES.md."
        )
    else:
        lines.append(
            "Kết luận: có điểm chưa nhất quán. Chạy lại survey/train/evaluate "
            "theo đúng thứ tự hoặc kiểm tra các FAIL ở trên."
        )
    return "\n".join(lines)
