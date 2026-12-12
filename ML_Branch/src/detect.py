#!/usr/bin/env python
"""Runtime detection over CICFlowMeter CSV files.

The watcher is deliberately conservative:

* a CSV modified less than ``runtime.stable_file_seconds`` ago is considered
  still being written and is skipped;
* every successfully processed file is recorded in ``runtime.state_file`` and
  is never processed again (re-scoring is still idempotent because ES ``_id``
  is deterministic);
* an invalid file is logged, recorded as failed, and never stops the loop;
* all scores are written to ``ids-ml-flows-*`` when ``write_all_scores`` is true;
  only positives go to ``ids-ml-alerts-*``;
* Elasticsearch failures spool locally via ``es_writer.EsWriter``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import logging
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
import pandas as pd

from src.config import Config, ConfigError, ensure_project_dirs, load_config
from src.context_features import (
    ContextSettings,
    compute_context_features,
    context_settings_from_config,
    model_feature_columns,
)
from src.es_writer import EsWriter, EsWriterError, WriteResult, deterministic_id
from src.features import (
    FeatureError,
    SchemaError,
    extra_aliases_from_config,
    flow_end_times,
    ignored_columns_from_config,
    normalize_protocol,
    parse_timestamp_column,
    read_flow_csv,
    runtime_timestamp_settings_from_config,
)
from src.labels import LabelError
from src.logging_utils import setup_logging
from src.manifest import ManifestError
from src.model_io import ModelArtifactError, ModelBundle, load_model_bundle
from src.reporting import utc_now_iso
from src.schema import CANONICAL_FEATURES
from src.scoring import ScoringError, anomaly_scores
from src.window_model import (
    WindowModelBundle,
    WindowModelError,
    build_windows,
    load_window_bundle,
    score_windows,
    window_flags,
    window_settings_from_config,
)

logger = logging.getLogger("detect")


class DetectError(ValueError):
    """Runtime detection cannot proceed."""


@dataclass
class RuntimeContext:
    config: Config
    bundle: ModelBundle
    metadata: dict[str, Any]
    extractor_version: str | None
    context_settings: ContextSettings
    model_features: tuple[str, ...]
    window_bundle: WindowModelBundle | None = None
    window_metadata: dict[str, Any] | None = None
    warnings: list[str] = field(default_factory=list)


def _iso(value: Any) -> str:
    timestamp = pd.Timestamp(value)
    if timestamp.tzinfo is None:
        timestamp = timestamp.tz_localize("UTC")
    return timestamp.tz_convert("UTC").isoformat().replace("+00:00", "Z")


def load_runtime_context(config: Config) -> RuntimeContext:
    models_dir = config.resolve_path("paths.models_dir")
    model_path = models_dir / "model.joblib"
    metadata_path = models_dir / "metadata.json"
    bundle = load_model_bundle(model_path)
    if not metadata_path.exists():
        raise DetectError(f"Model metadata not found: {metadata_path}")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

    if metadata.get("model_version") != bundle.model_version:
        raise DetectError("metadata.json model_version does not match model.joblib")
    if list(metadata.get("feature_columns", [])) != list(bundle.feature_columns):
        raise DetectError(
            "metadata.json feature_columns do not match the model artifact; "
            "rebuild the model and metadata together"
        )
    context_settings = context_settings_from_config(config)
    model_features = model_feature_columns(context_settings)
    if tuple(model_features) != tuple(bundle.feature_columns):
        raise DetectError(
            "config context.enabled/window/features do not match the trained "
            "model feature list; retrain or use the matching config"
        )
    metadata_context = metadata.get("context", {})
    if bool(metadata_context.get("enabled", False)) != context_settings.enabled:
        raise DetectError(
            "metadata context.enabled differs from config; retrain the model"
        )
    if abs(float(metadata.get("threshold", float("nan"))) - bundle.threshold) > 1e-12:
        logger.warning(
            "metadata threshold differs from model artifact; using artifact threshold",
            extra={
                "metadata_threshold": metadata.get("threshold"),
                "artifact_threshold": bundle.threshold,
            },
        )

    # Validate IDS_RUNTIME_TIMEZONE early; runtime timestamps are parsed with
    # it instead of dataset.source_timezone (CICIDS2017-only setting).
    runtime_timestamp_settings_from_config(config)

    runtime_version = config.get("extractor.version")
    trained_version = metadata.get("extractor_version")
    warnings: list[str] = []
    if runtime_version and trained_version and str(runtime_version) != str(trained_version):
        warnings.append(
            f"extractor_version mismatch: runtime={runtime_version!r}, "
            f"trained={trained_version!r}"
        )
        logger.warning(warnings[-1])
    extractor_version = runtime_version or trained_version

    window_bundle = None
    window_metadata = None
    window_settings = window_settings_from_config(config)
    if window_settings.enabled:
        window_path = models_dir / "window_model.joblib"
        window_meta_path = models_dir / "window_metadata.json"
        if not window_path.is_file() or not window_meta_path.is_file():
            raise DetectError(
                "window_model.enabled=true but window artifacts are missing; "
                "run train.py with window_model.enabled=true"
            )
        window_bundle = load_window_bundle(window_path)
        window_metadata = json.loads(window_meta_path.read_text(encoding="utf-8"))
        if window_metadata.get("model_version") != window_bundle.model_version:
            raise DetectError("window metadata/model_version mismatch")
        if window_metadata.get("config_hash") != config.hash():
            raise DetectError(
                "window metadata config_hash differs from current config; retrain"
            )
        if window_metadata.get("context", {}).get("window_seconds") != (
            context_settings.window_seconds
        ):
            raise DetectError("window metadata window_seconds differs from config")

    return RuntimeContext(
        config=config,
        bundle=bundle,
        metadata=metadata,
        extractor_version=extractor_version,
        context_settings=context_settings,
        model_features=tuple(model_features),
        window_bundle=window_bundle,
        window_metadata=window_metadata,
        warnings=warnings,
    )


def _valid_ip(value: Any) -> bool:
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return False
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _align_and_validate(
    frame: pd.DataFrame,
    X: pd.DataFrame,
    ctx: RuntimeContext,
    *,
    source: str,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series, pd.Series, dict[str, int]]:
    """Drop rows with unusable timestamp/metadata/protocol/duration values."""
    meta = frame.loc[X.index].copy()
    timestamps = parse_timestamp_column(
        meta,
        settings=runtime_timestamp_settings_from_config(ctx.config),
        source=source,
    )
    duration = pd.to_numeric(meta["Flow Duration"], errors="coerce")
    protocols = normalize_protocol(
        meta["Protocol"],
        ctx.config.get("dataset.protocol_map"),
        source=source,
        strict=False,
    )
    src_ok = meta["Src IP"].map(_valid_ip).to_numpy(dtype=bool)
    dst_ok = meta["Dst IP"].map(_valid_ip).to_numpy(dtype=bool)
    ports = meta[["Src Port", "Dst Port"]].apply(pd.to_numeric, errors="coerce")
    ports_ok = (
        ports.notna().all(axis=1).to_numpy(dtype=bool)
        & (ports["Src Port"].fillna(-1).to_numpy() >= 0).astype(bool)
        & (ports["Src Port"].fillna(65536).to_numpy() <= 65535).astype(bool)
        & (ports["Dst Port"].fillna(-1).to_numpy() >= 0).astype(bool)
        & (ports["Dst Port"].fillna(65536).to_numpy() <= 65535).astype(bool)
    )
    flow_id_ok = meta["Flow ID"].notna().to_numpy(dtype=bool)
    valid = (
        timestamps.notna().to_numpy(dtype=bool)
        & duration.notna().to_numpy(dtype=bool)
        & (duration.to_numpy(dtype="float64") >= 0)
        & protocols.notna().to_numpy(dtype=bool)
        & src_ok
        & dst_ok
        & ports_ok
        & flow_id_ok
    )
    rejected = int((~valid).sum())
    stats = {
        "rejected_rows": rejected,
        "bad_timestamp": int(timestamps.isna().sum()),
        "bad_duration": int((duration.isna() | (duration < 0)).sum()),
        "bad_protocol": int(protocols.isna().sum()),
        "bad_ip": int((~src_ok).sum() + (~dst_ok).sum()),
        "bad_port": int((~ports_ok).sum()),
        "missing_flow_id": int((~flow_id_ok).sum()),
    }
    if rejected:
        logger.warning(
            "Skipped rows with invalid runtime metadata",
            extra={"source": source, **stats},
        )
    X = X.loc[valid].copy()
    meta = meta.loc[valid].copy()
    timestamps = timestamps.loc[valid].reset_index(drop=True)
    durations = duration.loc[valid].reset_index(drop=True)
    protocols = protocols.loc[valid].reset_index(drop=True)
    ends = flow_end_times(timestamps, durations, source=source)
    return meta, X, timestamps, ends, protocols, stats


def build_documents(
    meta: pd.DataFrame,
    X: pd.DataFrame,
    timestamps: pd.Series,
    ends: pd.Series,
    protocols: pd.Series,
    scores: np.ndarray,
    ctx: RuntimeContext,
    *,
    batch_file: str,
    detection_time: dt.datetime,
    inference_ms: float,
) -> list[dict[str, Any]]:
    threshold = float(ctx.bundle.threshold)
    model_version = ctx.bundle.model_version
    detection_iso = _iso(detection_time)
    documents: list[dict[str, Any]] = []
    for position in range(len(meta)):
        row = meta.iloc[position]
        start_iso = _iso(timestamps.iloc[position])
        end_iso = _iso(ends.iloc[position])
        score = float(scores[position])
        flow_id = str(row["Flow ID"])
        is_pos = bool(score > threshold)
        documents.append(
            {
                "_id": deterministic_id(flow_id, start_iso, model_version),
                "@timestamp": detection_iso,
                "flow_start_time": start_iso,
                "flow_end_time": end_iso,
                "src_ip": str(row["Src IP"]),
                "dst_ip": str(row["Dst IP"]),
                "src_port": int(row["Src Port"]),
                "dst_port": int(row["Dst Port"]),
                "protocol": int(protocols.iloc[position]),
                "flow_id": flow_id,
                "source": "ml",
                "detector": "isolation_forest",
                "model_version": model_version,
                "extractor_version": ctx.extractor_version,
                "batch_file": batch_file,
                "anomaly_score": score,
                "threshold": threshold,
                "is_anomaly": is_pos,
                "score_margin": score - threshold,
                "category": None,
                "attack_type": None,
                "inference_ms": round(inference_ms, 3),
            }
        )
    return documents


def build_window_documents(
    windows: pd.DataFrame,
    volume_scores: np.ndarray,
    service_scores: np.ndarray,
    volume_flags: np.ndarray,
    service_flags: np.ndarray,
    ctx: RuntimeContext,
    *,
    batch_file: str,
    detection_time: dt.datetime,
    inference_ms: float,
) -> list[dict[str, Any]]:
    if ctx.window_bundle is None:
        return []
    bundle = ctx.window_bundle
    detection_iso = _iso(detection_time)
    documents: list[dict[str, Any]] = []
    for position, row in windows.reset_index(drop=True).iterrows():
        variants = (
            (
                "volume",
                bool(volume_flags[position]),
                float(volume_scores[position]),
                float(bundle.volume_threshold),
            ),
            (
                "service",
                bool(service_flags[position]),
                float(service_scores[position]),
                float(bundle.service_threshold),
            ),
        )
        start_iso = _iso(row["window_start"])
        end_iso = _iso(row["window_end"])
        src = str(row["src"])
        dst = row.get("dominant_dst_ip")
        dst = str(dst) if dst is not None and not pd.isna(dst) else None
        if dst is not None and not _valid_ip(dst):
            dst = None
        dst_port = row.get("dominant_dst_port")
        dst_port = (
            int(dst_port)
            if dst_port is not None
            and not pd.isna(dst_port)
            and 0 <= int(dst_port) <= 65535
            else None
        )
        for detector_name, flagged, score, threshold in variants:
            if not flagged:
                continue
            flow_id = f"window:{src}:{start_iso}:{detector_name}"
            documents.append(
                {
                    "_id": deterministic_id(flow_id, start_iso, bundle.model_version),
                    "@timestamp": detection_iso,
                    "flow_start_time": start_iso,
                    "flow_end_time": end_iso,
                    "src_ip": src,
                    "dst_ip": dst,
                    "src_port": None,
                    "dst_port": dst_port,
                    "protocol": None,
                    "flow_id": flow_id,
                    "source": "ml",
                    "detector": f"isolation_forest_window_{detector_name}",
                    "model_version": bundle.model_version,
                    "extractor_version": ctx.extractor_version,
                    "batch_file": batch_file,
                    "anomaly_score": score,
                    "threshold": threshold,
                    "is_anomaly": True,
                    "score_margin": score - threshold,
                    "category": None,
                    "attack_type": None,
                    "inference_ms": round(inference_ms, 3),
                    "detection_unit": "window",
                    "window_seconds": int(bundle.window_seconds),
                    "window_flow_count": int(row["flow_count"]),
                    "window_unique_dst_ips": int(row["ctx_unique_dst_ips_60s"]),
                    "window_unique_dst_ports": int(row["ctx_unique_dst_ports_60s"]),
                }
            )
    return documents


def detect_file(
    path: str | Path,
    ctx: RuntimeContext,
    writer: EsWriter,
    *,
    detection_time: dt.datetime | None = None,
) -> dict[str, Any]:
    """Process one CSV file. Exceptions are handled by the caller/loop."""
    file_path = Path(path)
    detection_time = detection_time or dt.datetime.now(dt.timezone.utc)
    csv_detected_at = dt.datetime.fromtimestamp(
        file_path.stat().st_mtime, dt.timezone.utc
    )
    read_started = time.perf_counter()
    frame = read_flow_csv(
        file_path,
        extra_aliases=extra_aliases_from_config(ctx.config),
        ignored_columns=ignored_columns_from_config(ctx.config),
        require_metadata=True,
        require_label=False,
        allow_extra_columns=bool(ctx.config.get("preprocessing.allow_extra_columns")),
    )
    read_ms = (time.perf_counter() - read_started) * 1000.0

    inference_started_at = dt.datetime.now(dt.timezone.utc)
    inference_started = time.perf_counter()
    working = frame
    all_timestamps: pd.Series | None = None
    if ctx.context_settings.enabled:
        all_timestamps = parse_timestamp_column(
            frame,
            settings=runtime_timestamp_settings_from_config(ctx.config),
            source=str(file_path),
        )
        context = compute_context_features(
            frame,
            all_timestamps,
            ctx.context_settings,
            include_service_ratios=ctx.window_bundle is not None,
            source=str(file_path),
        )
        working = frame.copy()
        for column in context.columns:
            working[column] = context[column]
    X = ctx.bundle.preprocessor.transform(
        working.loc[:, list(ctx.model_features)], source=str(file_path)
    )
    meta, X, timestamps, ends, protocols, rejection = _align_and_validate(
        working, X, ctx, source=str(file_path)
    )
    if X.empty:
        scores = np.array([], dtype="float64")
        flow_documents: list[dict[str, Any]] = []
        flow_alerts: list[dict[str, Any]] = []
        window_documents: list[dict[str, Any]] = []
        window_count = 0
    else:
        scores = anomaly_scores(ctx.bundle.model, X)
        flow_alerts = []
        window_documents = []
        window_count = 0
        if ctx.window_bundle is not None and all_timestamps is not None:
            valid_index = meta.index
            windows = build_windows(
                working.loc[valid_index],
                all_timestamps.loc[valid_index],
                ctx.context_settings,
                source=str(file_path),
            )
            window_count = int(len(windows))
            if not windows.empty:
                volume, service, vflag, sflag, _union = window_flags(
                    ctx.window_bundle, windows
                )
                window_documents = build_window_documents(
                    windows,
                    volume,
                    service,
                    vflag,
                    sflag,
                    ctx,
                    batch_file=file_path.name,
                    detection_time=detection_time,
                    inference_ms=0.0,
                )
        inference_ms = (time.perf_counter() - inference_started) * 1000.0
        flow_documents = build_documents(
            meta,
            X,
            timestamps,
            ends,
            protocols,
            scores,
            ctx,
            batch_file=file_path.name,
            detection_time=detection_time,
            inference_ms=inference_ms,
        )
        flow_alerts = [doc for doc in flow_documents if doc["is_anomaly"]]
        for doc in window_documents:
            doc["inference_ms"] = round(inference_ms, 3)
    inference_ms = (time.perf_counter() - inference_started) * 1000.0
    inference_finished_at = dt.datetime.now(dt.timezone.utc)

    write_all = bool(ctx.config.get("runtime.write_all_scores"))
    alerts = flow_alerts + window_documents
    es_write_started_at = dt.datetime.now(dt.timezone.utc)
    es_started = time.perf_counter()
    write_results: list[WriteResult] = []
    if alerts:
        write_results.extend(
            writer.write_documents(writer.alerts_index(detection_time), alerts)
        )
    if write_all and flow_documents:
        write_results.extend(
            writer.write_documents(writer.flows_index(detection_time), flow_documents)
        )
    es_write_ms = (time.perf_counter() - es_started) * 1000.0
    es_write_finished_at = dt.datetime.now(dt.timezone.utc)

    succeeded = sum(result.succeeded for result in write_results)
    failed = sum(result.failed for result in write_results)
    spooled = sum(result.spooled for result in write_results)
    return {
        "file": file_path.name,
        "path": str(file_path),
        "status": "success",
        "processed_at_utc": utc_now_iso(),
        "csv_detected_at": _iso(csv_detected_at),
        "rows_read": int(len(frame)),
        "rows_scored": int(len(flow_documents)),
        "alert_documents": int(len(alerts)),
        "flow_alert_documents": int(len(flow_alerts)),
        "window_alert_documents": int(len(window_documents)),
        "flow_documents": int(len(flow_documents) if write_all else 0),
        "window_documents": int(window_count),
        "es_succeeded": int(succeeded),
        "es_failed": int(failed),
        "es_spooled": int(spooled),
        "rejected_rows": rejection,
        "timings": {
            "read_ms": round(read_ms, 3),
            "inference_started_at": _iso(inference_started_at),
            "inference_finished_at": _iso(inference_finished_at),
            "inference_ms": round(inference_ms, 3),
            "es_write_started_at": _iso(es_write_started_at),
            "es_write_finished_at": _iso(es_write_finished_at),
            "es_write_ms": round(es_write_ms, 3),
        },
        "warnings": list(ctx.warnings),
        "runtime_timezone": runtime_timestamp_settings_from_config(
            ctx.config
        ).source_timezone,
    }


# ---------------------------------------------------------------------------
# State / watcher
# ---------------------------------------------------------------------------


def _state_path(config: Config) -> Path:
    return config.resolve_path("runtime.state_file")


def load_state(config: Config) -> dict[str, Any]:
    path = _state_path(config)
    if not path.exists():
        return {"version": 1, "files": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.error("Cannot read detect state %s: %s", path, exc)
        return {"version": 1, "files": {}}
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        return {"version": 1, "files": {}}
    return data


def save_state(config: Config, state: Mapping[str, Any]) -> Path:
    path = _state_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(state, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink(missing_ok=True)
    return path


def append_timings(config: Config, record: Mapping[str, Any]) -> None:
    path = config.resolve_path("runtime.timings_file")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")


def _eligible_files(flows_dir: Path, state: Mapping[str, Any], stable_seconds: float) -> list[Path]:
    now = time.time()
    processed = set(state.get("files", {}))
    candidates: list[Path] = []
    for path in sorted(flows_dir.glob("*.csv")):
        if path.name in processed:
            continue
        try:
            age = now - path.stat().st_mtime
        except OSError:
            continue
        if age < stable_seconds:
            logger.info(
                "Skipping CSV that may still be written",
                extra={"file": path.name, "age_s": round(age, 3)},
            )
            continue
        candidates.append(path)
    return candidates


def detect_once(
    config: Config,
    *,
    writer: EsWriter | None = None,
    max_files: int | None = None,
) -> list[dict[str, Any]]:
    ensure_project_dirs(config)
    ctx = load_runtime_context(config)
    flows_dir = config.resolve_path("paths.runtime_flows_dir")
    flows_dir.mkdir(parents=True, exist_ok=True)
    writer = writer or EsWriter(config)
    writer.ensure_ready()
    spool_summary = writer.resend_spool()
    if spool_summary["files"]:
        logger.info("Spool re-send summary", extra=spool_summary)

    state = load_state(config)
    results: list[dict[str, Any]] = []
    candidates = _eligible_files(
        flows_dir,
        state,
        float(config.get("runtime.stable_file_seconds")),
    )
    if max_files is not None:
        candidates = candidates[:max_files]

    for path in candidates:
        stat = path.stat()
        if stat.st_size == 0:
            result = {
                "file": path.name,
                "path": str(path),
                "status": "failed",
                "processed_at_utc": utc_now_iso(),
                "error": "empty CSV file",
                "size_bytes": 0,
                "mtime_ns": stat.st_mtime_ns,
            }
            logger.error("Skipping empty CSV", extra={"file": path.name})
        else:
            try:
                result = detect_file(path, ctx, writer)
                result["size_bytes"] = int(stat.st_size)
                result["mtime_ns"] = int(stat.st_mtime_ns)
            except Exception as exc:  # one bad file must not stop the loop
                logger.exception("Detection failed for %s", path)
                result = {
                    "file": path.name,
                    "path": str(path),
                    "status": "failed",
                    "processed_at_utc": utc_now_iso(),
                    "error": f"{type(exc).__name__}: {exc}",
                    "size_bytes": int(stat.st_size),
                    "mtime_ns": int(stat.st_mtime_ns),
                }
        state["files"][path.name] = result
        save_state(config, state)
        append_timings(
            config,
            {
                "file": path.name,
                "status": result["status"],
                "processed_at_utc": result["processed_at_utc"],
                "rows_scored": result.get("rows_scored"),
                "alert_documents": result.get("alert_documents"),
                "es_succeeded": result.get("es_succeeded"),
                "es_failed": result.get("es_failed"),
                "es_spooled": result.get("es_spooled"),
                "timings": result.get("timings"),
                "error": result.get("error"),
            },
        )
        results.append(result)
    return results


def run_detect(
    config: Config,
    *,
    once: bool = True,
    writer: EsWriter | None = None,
    max_files: int | None = None,
) -> list[dict[str, Any]]:
    if once:
        return detect_once(config, writer=writer, max_files=max_files)
    interval = float(config.get("runtime.poll_interval_seconds"))
    all_results: list[dict[str, Any]] = []
    logger.info("Starting detect watch loop", extra={"poll_interval_s": interval})
    try:
        while True:
            all_results.extend(detect_once(config, writer=writer, max_files=max_files))
            time.sleep(interval)
    except KeyboardInterrupt:
        logger.info("Detect watch loop stopped")
    return all_results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--once", action="store_true", help="Process eligible files and exit")
    parser.add_argument("--max-files", type=int, default=None)
    parser.add_argument("--log-level", default="INFO")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.log_level)
    try:
        config = load_config(args.config)
        results = run_detect(
            config, once=args.once, max_files=args.max_files
        )
    except (
        ConfigError,
        DetectError,
        ModelArtifactError,
        FeatureError,
        SchemaError,
        ScoringError,
        EsWriterError,
        ManifestError,
        LabelError,
        OSError,
    ) as exc:
        logger.error("Detection failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"Processed {len(results)} file(s)")
    for result in results:
        print(
            f"  {result['file']}: {result['status']} rows={result.get('rows_scored', 0)} "
            f"alerts={result.get('alert_documents', 0)} "
            f"spooled={result.get('es_spooled', 0)}"
            + (f" error={result.get('error')}" if result.get("error") else "")
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
