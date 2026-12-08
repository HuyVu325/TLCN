"""Data survey used before any model is trained.

Reports, for every CICIDS2017 relabel file:

* raw column names (including leading spaces) and how they map to the schema,
* the first N rows,
* every distinct ``Label`` value with counts,
* row count and timestamp range/weekdays.

The survey never modifies ``data/.../raw``.  It is intentionally independent
of the model and does not apply ``dataset.attack_mapping``: the point is to
show the actual values so the operator can approve the mapping.
"""

from __future__ import annotations

import csv
import datetime as dt
import json
import logging
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

import pandas as pd

from src.config import WEEKDAYS
from src.daymap import DayMap, load_day_map
from src.features import (
    DEFAULT_TIMESTAMP_FORMATS,
    TimestampSettings,
    analyze_columns,
    build_column_lookup,
    column_key,
    local_weekdays,
    parse_timestamps,
)
from src.schema import DUPLICATE_FEATURE_COLUMNS

logger = logging.getLogger(__name__)

CHUNK_SIZE = 200_000


class SurveyError(ValueError):
    """The survey could not read a file/structure."""


@dataclass(frozen=True)
class SurveySettings:
    label_column: str = "Label"
    timestamp_column: str = "Timestamp"
    source_timezone: str = "America/Moncton"
    dayfirst: bool = True
    timestamp_formats: tuple[str, ...] = DEFAULT_TIMESTAMP_FORMATS
    extra_aliases: Mapping[str, str] = field(default_factory=dict)
    ignored_columns: tuple[str, ...] = ()
    allow_extra_columns: bool = False
    sample_rows: int = 5

    def timestamp_settings(self) -> TimestampSettings:
        settings = TimestampSettings(
            source_timezone=self.source_timezone,
            dayfirst=self.dayfirst,
            formats=self.timestamp_formats,
        )
        settings.validate()
        return settings

    def to_dict(self) -> dict[str, Any]:
        return {
            "label_column": self.label_column,
            "timestamp_column": self.timestamp_column,
            "source_timezone": self.source_timezone,
            "dayfirst": self.dayfirst,
            "timestamp_formats": list(self.timestamp_formats),
            "extra_aliases": dict(self.extra_aliases),
            "ignored_columns": list(self.ignored_columns),
            "allow_extra_columns": self.allow_extra_columns,
            "sample_rows": self.sample_rows,
        }


def _utc_now_iso() -> str:
    return (
        dt.datetime.now(dt.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _utc_iso_scalar(value: Any) -> str | None:
    if value is None or pd.isna(value):
        return None
    timestamp = pd.Timestamp(value)
    if timestamp.tzinfo is None:
        timestamp = timestamp.tz_localize("UTC")
    return timestamp.tz_convert("UTC").isoformat().replace("+00:00", "Z")


def detect_encoding(path: Path) -> str:
    """Best-effort encoding detection; CICIDS files are UTF-8/ASCII or Latin-1."""
    try:
        sample = path.read_bytes()[:1_048_576]
    except OSError as exc:
        raise SurveyError(f"{path}: cannot read file: {exc}") from exc
    for encoding in ("utf-8-sig", "latin-1"):
        try:
            sample.decode(encoding)
            return encoding
        except UnicodeDecodeError:
            continue
    return "latin-1"


def read_header_and_sample(
    path: Path, encoding: str, sample_rows: int
) -> tuple[list[str], list[list[str]]]:
    try:
        with path.open("r", encoding=encoding, newline="") as handle:
            reader = csv.reader(handle)
            try:
                header = next(reader)
            except StopIteration as exc:
                raise SurveyError(f"{path}: file is empty") from exc
            if not header or all(not str(name).strip() for name in header):
                raise SurveyError(f"{path}: CSV header is empty")
            sample: list[list[str]] = []
            for _ in range(max(0, sample_rows)):
                try:
                    sample.append(next(reader))
                except StopIteration:
                    break
    except UnicodeDecodeError as exc:
        raise SurveyError(f"{path}: cannot decode with {encoding}: {exc}") from exc
    except csv.Error as exc:
        raise SurveyError(f"{path}: CSV parser error: {exc}") from exc
    return header, sample


def _column_indices(
    header: Sequence[str],
    settings: SurveySettings,
) -> tuple[dict[str, int | None], dict[str, list[str]]]:
    lookup = build_column_lookup(settings.extra_aliases)
    duplicate_key = column_key(DUPLICATE_FEATURE_COLUMNS[0])
    resolved: list[tuple[str, str | None]] = []
    for raw in header:
        key = column_key(raw)
        canonical = lookup.get(key)
        if key == duplicate_key:
            canonical = "Fwd Header Length"
        resolved.append((str(raw), canonical))

    indices: dict[str, int | None] = {}
    duplicates: dict[str, list[str]] = {}
    for canonical in ("Label", "Timestamp"):
        matches = [
            (index, raw)
            for index, (raw, target) in enumerate(resolved)
            if target == canonical
        ]
        if len(matches) > 1:
            duplicates[canonical] = [raw for _index, raw in matches]
        indices[canonical] = matches[0][0] if matches else None
    return indices, duplicates


def _scan_labels_and_time(
    path: Path,
    encoding: str,
    *,
    label_index: int | None,
    timestamp_index: int | None,
    settings: SurveySettings,
) -> dict[str, Any]:
    indices = sorted({i for i in (label_index, timestamp_index) if i is not None})
    if not indices:
        indices = [0]
    positions = {index: pos for pos, index in enumerate(indices)}
    label_pos = positions.get(label_index) if label_index is not None else None
    timestamp_pos = positions.get(timestamp_index) if timestamp_index is not None else None

    label_counts: Counter[str] = Counter()
    whitespace_variants: Counter[str] = Counter()
    weekday_counts: Counter[str] = Counter()
    timestamp_min = None
    timestamp_max = None
    n_rows = 0
    n_timestamps = 0
    n_unparsed = 0
    parse_errors: list[str] = []
    ts_settings = settings.timestamp_settings()

    try:
        chunks = pd.read_csv(
            path,
            header=0,
            usecols=indices,
            dtype=str,
            keep_default_na=False,
            encoding=encoding,
            chunksize=CHUNK_SIZE,
            on_bad_lines="error",
        )
        for chunk in chunks:
            n_rows += len(chunk)

            if label_pos is not None:
                for value in chunk.iloc[:, label_pos]:
                    text = str(value)
                    stripped = text.strip()
                    key = stripped if stripped else "<EMPTY>"
                    label_counts[key] += 1
                    if stripped != text:
                        whitespace_variants[text] += 1

            if timestamp_pos is not None:
                raw_ts = chunk.iloc[:, timestamp_pos].reset_index(drop=True)
                present = raw_ts.map(
                    lambda value: str(value).strip() != ""
                )
                n_timestamps += int(present.sum())
                try:
                    parsed = parse_timestamps(
                        raw_ts,
                        ts_settings,
                        source=str(path),
                        on_error="coerce",
                    )
                except Exception as exc:  # keep surveying other columns
                    parse_errors.append(str(exc))
                    continue
                present_mask = present.to_numpy(dtype=bool)
                valid = parsed[present_mask].dropna()
                n_unparsed += int(present_mask.sum() - len(valid))
                if len(valid):
                    local_min = valid.min()
                    local_max = valid.max()
                    timestamp_min = (
                        local_min if timestamp_min is None else min(timestamp_min, local_min)
                    )
                    timestamp_max = (
                        local_max if timestamp_max is None else max(timestamp_max, local_max)
                    )
                    weekday_counts.update(
                        local_weekdays(valid, settings.source_timezone).tolist()
                    )
    except pd.errors.EmptyDataError:
        return {
            "n_rows": 0,
            "label_counts": {},
            "label_whitespace_variants": {},
            "timestamp": {
                "n_present": 0,
                "n_unparsed": 0,
                "min_utc": None,
                "max_utc": None,
                "weekdays": {},
                "errors": ["CSV has a header but no data rows"],
            },
        }
    except (pd.errors.ParserError, ValueError) as exc:
        raise SurveyError(f"{path}: cannot scan CSV: {exc}") from exc

    return {
        "n_rows": int(n_rows),
        "label_counts": dict(
            sorted(label_counts.items(), key=lambda item: (-item[1], item[0]))
        ),
        "label_whitespace_variants": dict(
            sorted(whitespace_variants.items(), key=lambda item: (-item[1], item[0]))
        ),
        "timestamp": {
            "n_present": int(n_timestamps),
            "n_unparsed": int(n_unparsed),
            "min_utc": _utc_iso_scalar(timestamp_min),
            "max_utc": _utc_iso_scalar(timestamp_max),
            "weekdays": dict(sorted(weekday_counts.items())),
            "errors": parse_errors[:5],
        },
    }


def survey_file(
    path: str | Path,
    settings: SurveySettings,
    *,
    day: str | None = None,
    day_map: DayMap | None = None,
) -> dict[str, Any]:
    """Survey one file; returns a JSON-serialisable dict, never raises per row."""
    file_path = Path(path)
    relative = (
        day_map.relative_path(file_path) if day_map is not None else file_path.name
    )
    entry: dict[str, Any] = {
        "day": day,
        "file": relative,
        "exists": file_path.is_file(),
        "size_bytes": file_path.stat().st_size if file_path.is_file() else None,
        "encoding": None,
        "columns_raw": [],
        "column_analysis": None,
        "sample_rows": [],
        "n_rows": 0,
        "label_counts": {},
        "label_whitespace_variants": {},
        "timestamp": {
            "n_present": 0,
            "n_unparsed": 0,
            "min_utc": None,
            "max_utc": None,
            "weekdays": {},
            "errors": [],
        },
        "warnings": [],
        "errors": [],
    }
    if not file_path.is_file():
        entry["errors"].append(f"File not found: {file_path}")
        return entry
    if file_path.stat().st_size == 0:
        entry["errors"].append("File is empty (0 bytes)")
        return entry

    try:
        encoding = detect_encoding(file_path)
        entry["encoding"] = encoding
        header, sample = read_header_and_sample(
            file_path, encoding, settings.sample_rows
        )
        entry["columns_raw"] = header
        entry["sample_rows"] = [
            {
                str(name): (row[index] if index < len(row) else None)
                for index, name in enumerate(header)
            }
            for row in sample
        ]

        if len({str(name).strip() for name in header}) != len(header):
            entry["warnings"].append(
                "Duplicate raw column names in header; position-based parsing used"
            )

        try:
            analysis = analyze_columns(
                header,
                extra_aliases=settings.extra_aliases,
                ignored_columns=settings.ignored_columns,
                allow_extra_columns=settings.allow_extra_columns,
            )
            entry["column_analysis"] = analysis.to_dict()
            if analysis.missing_features:
                entry["warnings"].append(
                    "Missing canonical feature(s): "
                    + ", ".join(analysis.missing_features)
                )
            if analysis.missing_metadata:
                entry["warnings"].append(
                    "Missing metadata column(s): "
                    + ", ".join(analysis.missing_metadata)
                )
            if analysis.unknown_columns:
                entry["warnings"].append(
                    "Unknown column(s): " + ", ".join(analysis.unknown_columns)
                )
        except Exception as exc:
            entry["errors"].append(f"Column analysis failed: {exc}")

        indices, duplicate_columns = _column_indices(header, settings)
        if duplicate_columns:
            entry["warnings"].append(
                "Multiple columns resolve to the same metadata field: "
                + json.dumps(duplicate_columns, ensure_ascii=False)
            )
        if indices["Label"] is None:
            entry["warnings"].append(
                f"Label column not found (configured {settings.label_column!r})"
            )
        if indices["Timestamp"] is None:
            entry["warnings"].append(
                f"Timestamp column not found (configured {settings.timestamp_column!r})"
            )

        scan = _scan_labels_and_time(
            file_path,
            encoding,
            label_index=indices["Label"],
            timestamp_index=indices["Timestamp"],
            settings=settings,
        )
        entry.update(scan)

        weekdays = entry["timestamp"].get("weekdays", {})
        if day and weekdays:
            expected = str(day).strip().casefold()
            unexpected = sorted(set(weekdays) - {expected})
            if unexpected:
                entry["warnings"].append(
                    f"Timestamps fall on weekday(s) {', '.join(unexpected)} but the "
                    f"file is mapped to {expected}"
                )
        if entry["timestamp"].get("n_unparsed"):
            entry["warnings"].append(
                f"{entry['timestamp']['n_unparsed']} timestamp(s) could not be parsed"
            )
        if entry["n_rows"] == 0:
            entry["warnings"].append("CSV contains no data rows")
    except Exception as exc:  # survey is diagnostic: never abort all files
        entry["errors"].append(f"{type(exc).__name__}: {exc}")
        logger.exception("Survey failed for %s", file_path)
    return entry


def survey_dataset(
    day_map: DayMap,
    settings: SurveySettings,
    *,
    allow_missing: bool = False,
    config_hash: str | None = None,
) -> dict[str, Any]:
    """Survey every file assigned in the day map."""
    files: list[dict[str, Any]] = []
    totals: Counter[str] = Counter()
    total_rows = 0
    warnings: list[str] = []
    errors: list[str] = []

    if not day_map.all_files():
        warnings.append(
            "day_map.yaml contains no files. Fill in the actual relabel CSV "
            "filenames under data/cicids2017_relabel/raw/ and rerun."
        )

    for day in WEEKDAYS:
        for path in day_map.files_for(day):
            if not path.is_file() and not allow_missing:
                raise SurveyError(
                    f"Configured file does not exist: {path}. Use --allow-missing "
                    f"to survey the files that are present."
                )
            entry = survey_file(path, settings, day=day, day_map=day_map)
            files.append(entry)
            total_rows += int(entry.get("n_rows") or 0)
            totals.update(entry.get("label_counts") or {})
            warnings.extend(
                f"{day}/{entry['file']}: {w}" for w in entry.get("warnings", [])
            )
            errors.extend(
                f"{day}/{entry['file']}: {e}" for e in entry.get("errors", [])
            )

    analyses = [
        entry["column_analysis"] for entry in files if entry.get("column_analysis")
    ]
    nonempty = bool(files) and all(int(entry.get("n_rows") or 0) > 0 for entry in files)
    ready_training = (
        nonempty
        and len(analyses) == len(files)
        and all(analysis.get("ready_for_training") for analysis in analyses)
    )
    ready_runtime = (
        nonempty
        and len(analyses) == len(files)
        and all(analysis.get("ready_for_runtime") for analysis in analyses)
    )

    return {
        "generated_at": _utc_now_iso(),
        "timezone": settings.source_timezone,
        "config_hash": config_hash,
        "day_map_path": str(day_map.path),
        "settings": settings.to_dict(),
        "day_map": day_map.as_dict(),
        "files": files,
        "totals": {
            "files": len(files),
            "n_rows": int(total_rows),
            "labels": dict(sorted(totals.items(), key=lambda item: (-item[1], item[0]))),
        },
        "schema_ready_for_training": ready_training,
        "schema_ready_for_runtime": ready_runtime,
        "warnings": warnings,
        "errors": errors,
    }


def write_survey_report(result: Mapping[str, Any], path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8") as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2)
    return destination


def format_survey_summary(result: Mapping[str, Any]) -> str:
    lines = [
        f"Data survey: {result.get('generated_at')} "
        f"(timezone {result.get('timezone')})",
    ]
    for entry in result.get("files", []):
        state = "ERROR" if entry.get("errors") else ("EMPTY" if not entry.get("n_rows") else "OK")
        labels = entry.get("label_counts") or {}
        label_text = ", ".join(f"{label}={count}" for label, count in labels.items())
        lines.append(
            f"[{state}] {entry.get('day')} {entry.get('file')}: "
            f"rows={entry.get('n_rows')} labels={{{label_text}}}"
        )
        analysis = entry.get("column_analysis") or {}
        if analysis:
            lines.append(
                f"      columns: {len(entry.get('columns_raw', []))} raw, "
                f"missing_features={len(analysis.get('missing_features', []))}, "
                f"missing_metadata={len(analysis.get('missing_metadata', []))}, "
                f"unknown={len(analysis.get('unknown_columns', []))}, "
                f"train_ready={analysis.get('ready_for_training')}, "
                f"runtime_ready={analysis.get('ready_for_runtime')}"
            )
        timestamp = entry.get("timestamp") or {}
        if timestamp.get("min_utc"):
            lines.append(
                f"      time: {timestamp.get('min_utc')} .. {timestamp.get('max_utc')} "
                f"weekdays={timestamp.get('weekdays')} "
                f"unparsed={timestamp.get('n_unparsed')}"
            )
        for warning in entry.get("warnings", []):
            lines.append(f"      WARNING: {warning}")
        for error in entry.get("errors", []):
            lines.append(f"      ERROR: {error}")

    totals = result.get("totals", {})
    labels = totals.get("labels", {})
    lines.append(
        f"TOTAL files={totals.get('files')} rows={totals.get('n_rows')} "
        f"labels={{{', '.join(f'{k}={v}' for k, v in labels.items())}}}"
    )
    lines.append(
        f"schema_ready_for_training={result.get('schema_ready_for_training')} "
        f"schema_ready_for_runtime={result.get('schema_ready_for_runtime')}"
    )
    for warning in result.get("warnings", []):
        lines.append(f"WARNING: {warning}")
    for error in result.get("errors", []):
        lines.append(f"ERROR: {error}")
    return "\n".join(lines)


def run_self_check() -> dict[str, Any]:
    """Generate a tiny synthetic dataset in a temp dir and survey it."""
    from src.synthetic import (
        make_synthetic_day_file,
        synthetic_flows,
        write_cicids_style_csv,
    )

    with tempfile.TemporaryDirectory(prefix="ids_survey_selfcheck_") as tmp:
        raw = Path(tmp) / "raw"
        raw.mkdir(parents=True)
        make_synthetic_day_file(
            raw, "monday", benign=60, seed=11, filename="Monday-synthetic.csv"
        )
        tuesday = synthetic_flows(
            55,
            seed=12,
            labels={"BENIGN": 40, "DoS Hulk": 10, "Attempted": 5},
            day="tuesday",
        )
        write_cicids_style_csv(tuesday, raw / "Tuesday-synthetic.csv")

        map_path = Path(tmp) / "day_map.yaml"
        map_path.write_text(
            "days:\n"
            "  monday:\n"
            "    - Monday-synthetic.csv\n"
            "  tuesday:\n"
            "    - Tuesday-synthetic.csv\n",
            encoding="utf-8",
        )
        day_map = load_day_map(map_path, raw, require_exists=True)
        settings = SurveySettings(sample_rows=3)
        result = survey_dataset(day_map, settings)

        monday = next(entry for entry in result["files"] if entry["day"] == "monday")
        tuesday_entry = next(
            entry for entry in result["files"] if entry["day"] == "tuesday"
        )

        def require(condition: bool, message: str) -> None:
            if not condition:
                raise SurveyError(f"Self-check failed: {message}")

        require(monday["n_rows"] == 60, f"Monday rows = {monday['n_rows']}")
        require(
            monday["label_counts"] == {"BENIGN": 60},
            f"Monday labels = {monday['label_counts']}",
        )
        require(
            tuesday_entry["n_rows"] == 55,
            f"Tuesday rows = {tuesday_entry['n_rows']}",
        )
        require(
            tuesday_entry["label_counts"].get("Attempted") == 5,
            "Tuesday 'Attempted' label missing",
        )
        require(
            result["schema_ready_for_training"] is True,
            "schema not ready for training",
        )
        require(len(monday["sample_rows"]) == 3, "sample rows missing")
        require(not result["errors"], f"survey errors: {result['errors']}")
        require(
            not monday["timestamp"]["weekdays"]
            or monday["timestamp"]["weekdays"] == {"monday": 60},
            f"Monday weekdays = {monday['timestamp']['weekdays']}",
        )
        return result
