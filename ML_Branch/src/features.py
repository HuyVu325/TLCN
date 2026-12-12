"""Column normalisation, cleaning and feature preprocessing.

This module is the *single* preprocessing path used by training, evaluation,
calibration and runtime detection.  It deliberately knows nothing about
Isolation Forest or Elasticsearch.

Key invariants
--------------
* ``normalize_columns`` either returns a frame with every canonical feature or
  raises ``SchemaError``.  It never silently fills missing columns with 0.
* Median imputation values are learned from the training data only and stored
  in ``metadata.json`` (via ``FlowPreprocessor.to_dict``).
* Feature order is fixed by ``src.schema.CANONICAL_FEATURES`` and persisted.
* ``anomaly_score`` sign handling lives in the detection layer, not here.
"""

from __future__ import annotations

import logging
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import numpy as np
import pandas as pd

from src.schema import (
    ALLOW_NEGATIVE_FEATURES,
    ALL_CANONICAL_COLUMNS,
    CANONICAL_FEATURES,
    COLUMN_ALIASES,
    CONTEXT_FEATURES,
    DEFAULT_LOG1P_FEATURES,
    DUPLICATE_FEATURE_COLUMNS,
    LABEL_COLUMN,
    METADATA_COLUMNS,
    RUNTIME_IGNORED_COLUMNS,
    valid_model_feature_columns,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class FeatureError(ValueError):
    """Base error for flow feature processing."""


class SchemaError(FeatureError):
    """The CSV does not match the expected flow schema."""


class EmptyFlowFileError(FeatureError):
    """A flow CSV has no header or no data rows."""


class TimestampError(FeatureError):
    """A timestamp column could not be parsed unambiguously."""


class ProtocolError(FeatureError):
    """A protocol value could not be normalised."""


# ---------------------------------------------------------------------------
# Column-name resolution
# ---------------------------------------------------------------------------

CANONICAL_SET = frozenset(ALL_CANONICAL_COLUMNS)
_DUPLICATE_KEY = DUPLICATE_FEATURE_COLUMNS[0].casefold()


def clean_column_name(name: Any) -> str:
    """Remove BOM and surrounding whitespace from a column name."""
    return str(name).replace("﻿", "").strip()


def column_key(name: Any) -> str:
    """Case/spacing-insensitive lookup key for a column name."""
    return " ".join(clean_column_name(name).split()).casefold()


def build_column_lookup(
    extra_aliases: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return ``key -> canonical name`` including built-in and configured aliases."""
    lookup: dict[str, str] = {column_key(c): c for c in ALL_CANONICAL_COLUMNS}
    for raw, canonical in COLUMN_ALIASES.items():
        target = _validate_alias_target(raw, canonical)
        key = column_key(raw)
        existing = lookup.get(key)
        if existing is not None and existing != target:
            raise SchemaError(
                f"Alias {raw!r} -> {target!r} conflicts with existing mapping "
                f"to {existing!r}"
            )
        lookup[key] = target

    for raw, canonical in (extra_aliases or {}).items():
        target = _validate_alias_target(raw, canonical)
        key = column_key(raw)
        existing = lookup.get(key)
        if existing is not None and existing != target:
            raise SchemaError(
                f"Configured alias {raw!r} -> {target!r} conflicts with "
                f"existing mapping to {existing!r}"
            )
        lookup[key] = target
    return lookup


def _validate_alias_target(raw: Any, canonical: Any) -> str:
    target = clean_column_name(canonical)
    if target not in CANONICAL_SET:
        raise SchemaError(
            f"Alias {raw!r} points to unknown canonical column {canonical!r}. "
            f"Valid targets are: {', '.join(ALL_CANONICAL_COLUMNS)}"
        )
    return target


def resolve_column_name(
    raw_name: Any, extra_aliases: Mapping[str, str] | None = None
) -> str | None:
    """Resolve one raw column name, or return None when it is unknown."""
    key = column_key(raw_name)
    if key == _DUPLICATE_KEY:
        return "Fwd Header Length"
    return build_column_lookup(extra_aliases).get(key)


@dataclass(frozen=True)
class _ResolvedColumns:
    resolved: tuple[str | None, ...]
    dropped: tuple[str, ...]
    unknown: tuple[str, ...]
    duplicate_raw: tuple[str, ...]
    whitespace: tuple[str, ...]
    conflicts: tuple[str, ...]
    used: tuple[tuple[str, str], ...]


def _resolve_columns(
    columns: Sequence[Any],
    *,
    extra_aliases: Mapping[str, str] | None = None,
    ignored_columns: Iterable[str] = (),
) -> _ResolvedColumns:
    lookup = build_column_lookup(extra_aliases)
    ignored_keys = {column_key(c) for c in ignored_columns}

    for ignored in ignored_columns:
        if column_key(ignored) in lookup:
            raise SchemaError(
                f"ignored_columns must not contain the canonical column "
                f"{ignored!r}; remove it or use a column_alias instead"
            )

    base_header_key = column_key("Fwd Header Length")
    base_header_present = any(column_key(col) == base_header_key for col in columns)

    resolved: list[str | None] = []
    dropped: list[str] = []
    unknown: list[str] = []
    duplicate_raw: list[str] = []
    whitespace: list[str] = []
    conflicts: list[str] = []
    used: dict[str, str] = {}
    seen_keys: set[str] = set()

    for raw in columns:
        cleaned = clean_column_name(raw)
        if not cleaned:
            raise SchemaError("Encountered an empty column name in the CSV header")

        raw_text = str(raw)
        if raw_text != cleaned:
            whitespace.append(raw_text)

        key = column_key(raw)
        if key in seen_keys:
            duplicate_raw.append(raw_text)
        seen_keys.add(key)

        if key in ignored_keys:
            resolved.append(None)
            dropped.append(raw_text)
            continue

        if key == _DUPLICATE_KEY:
            if base_header_present:
                # The real "Fwd Header Length" column exists somewhere in the
                # header, so drop the .1 copy regardless of column order.
                resolved.append(None)
                dropped.append(raw_text)
                continue
            target: str | None = "Fwd Header Length"
        else:
            target = lookup.get(key)

        if target is None:
            target = cleaned
            unknown.append(raw_text)

        if target in used:
            if key == _DUPLICATE_KEY:
                # Repeated duplicate header when the base column is absent.
                resolved.append(None)
                dropped.append(raw_text)
                continue
            conflicts.append(
                f"{used[target]!r} and {raw_text!r} both map to {target!r}"
            )
            resolved.append(None)
            continue

        used[target] = raw_text
        resolved.append(target)

    return _ResolvedColumns(
        resolved=tuple(resolved),
        dropped=tuple(dropped),
        unknown=tuple(unknown),
        duplicate_raw=tuple(duplicate_raw),
        whitespace=tuple(whitespace),
        conflicts=tuple(conflicts),
        used=tuple(used.items()),
    )


def _used_columns(resolved: _ResolvedColumns) -> set[str]:
    return {name for name, _raw in resolved.used}


def normalize_columns(
    df: pd.DataFrame,
    *,
    source: str = "<memory>",
    extra_aliases: Mapping[str, str] | None = None,
    ignored_columns: Iterable[str] = (),
    require_metadata: bool = False,
    require_label: bool = False,
    allow_extra_columns: bool = False,
) -> pd.DataFrame:
    """Rename raw CSV columns to the canonical schema and validate them.

    Parameters
    ----------
    require_metadata:
        Require all of ``Flow ID, Src IP, Dst IP, Src Port, Dst Port,
        Protocol, Timestamp``.  Use this for runtime CICFlowMeter output.
    require_label:
        Require a ``Label`` column.  Use this for labelled CICIDS data.
    allow_extra_columns:
        If false (default), unknown columns raise ``SchemaError`` instead of
        being carried through.  This catches a wrong file/extractor early.

    Raises
    ------
    SchemaError
        Missing/lost columns, duplicate mappings, unknown columns, or ignored
        columns that are actually canonical.
    """
    if not isinstance(df, pd.DataFrame):
        raise SchemaError(f"{source}: expected a pandas DataFrame")
    if len(df.columns) == 0:
        raise SchemaError(f"{source}: CSV has no columns")

    resolved = _resolve_columns(
        df.columns,
        extra_aliases=extra_aliases,
        ignored_columns=ignored_columns,
    )

    if resolved.duplicate_raw:
        raise SchemaError(
            f"{source}: duplicate raw column names after whitespace/BOM "
            f"normalisation: {', '.join(map(repr, resolved.duplicate_raw))}"
        )
    if resolved.conflicts:
        raise SchemaError(
            f"{source}: ambiguous column mapping: {'; '.join(resolved.conflicts)}"
        )

    used = _used_columns(resolved)
    missing_features = [c for c in CANONICAL_FEATURES if c not in used]
    if missing_features:
        raise SchemaError(
            f"{source}: missing required feature column(s): "
            f"{', '.join(missing_features)}. The extractor/schema may be "
            f"different; run scripts/survey_data.py first."
        )

    if require_metadata:
        missing_metadata = [c for c in METADATA_COLUMNS if c not in used]
        if missing_metadata:
            raise SchemaError(
                f"{source}: missing required metadata column(s): "
                f"{', '.join(missing_metadata)}"
            )

    if require_label and LABEL_COLUMN not in used:
        raise SchemaError(f"{source}: missing required Label column")

    if resolved.unknown and not allow_extra_columns:
        raise SchemaError(
            f"{source}: unknown column(s): {', '.join(map(repr, resolved.unknown))}. "
            f"Add a dataset.column_aliases entry, list them in "
            f"dataset.ignored_columns, or set preprocessing.allow_extra_columns."
        )

    keep_positions = [i for i, name in enumerate(resolved.resolved) if name is not None]
    out = df.iloc[:, keep_positions].copy()
    out.columns = [resolved.resolved[i] for i in keep_positions]

    extras = [c for c in out.columns if c not in CANONICAL_SET]
    ordered = (
        [c for c in METADATA_COLUMNS if c in out.columns]
        + list(CANONICAL_FEATURES)
        + ([LABEL_COLUMN] if LABEL_COLUMN in out.columns else [])
        + [c for c in extras if c != LABEL_COLUMN]
    )
    return out.loc[:, ordered]


@dataclass(frozen=True)
class ColumnAnalysis:
    """Non-raising view of how a raw header maps to the canonical schema."""

    raw_columns: tuple[str, ...]
    resolved_columns: tuple[tuple[str, str | None], ...]
    missing_features: tuple[str, ...]
    missing_metadata: tuple[str, ...]
    has_label: bool
    unknown_columns: tuple[str, ...]
    dropped_columns: tuple[str, ...]
    duplicate_raw_columns: tuple[str, ...]
    whitespace_columns: tuple[str, ...]
    conflicts: tuple[str, ...]
    ready_for_training: bool
    ready_for_runtime: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_columns": list(self.raw_columns),
            "resolved_columns": [
                {"raw": raw, "canonical": canonical}
                for raw, canonical in self.resolved_columns
            ],
            "missing_features": list(self.missing_features),
            "missing_metadata": list(self.missing_metadata),
            "has_label": self.has_label,
            "unknown_columns": list(self.unknown_columns),
            "dropped_columns": list(self.dropped_columns),
            "duplicate_raw_columns": list(self.duplicate_raw_columns),
            "whitespace_columns": list(self.whitespace_columns),
            "conflicts": list(self.conflicts),
            "ready_for_training": self.ready_for_training,
            "ready_for_runtime": self.ready_for_runtime,
        }


def analyze_columns(
    columns: Sequence[Any],
    *,
    extra_aliases: Mapping[str, str] | None = None,
    ignored_columns: Iterable[str] = (),
    allow_extra_columns: bool = False,
) -> ColumnAnalysis:
    """Inspect a header without raising on missing/extra columns."""
    raw_columns = tuple(str(c) for c in columns)
    resolved = _resolve_columns(
        columns,
        extra_aliases=extra_aliases,
        ignored_columns=ignored_columns,
    )
    used = _used_columns(resolved)
    missing_features = tuple(c for c in CANONICAL_FEATURES if c not in used)
    missing_metadata = tuple(c for c in METADATA_COLUMNS if c not in used)
    has_label = LABEL_COLUMN in used

    blocking = bool(
        missing_features
        or resolved.conflicts
        or resolved.duplicate_raw
        or (resolved.unknown and not allow_extra_columns)
    )
    return ColumnAnalysis(
        raw_columns=raw_columns,
        resolved_columns=tuple(
            (str(raw), canonical)
            for raw, canonical in zip(columns, resolved.resolved, strict=True)
        ),
        missing_features=missing_features,
        missing_metadata=missing_metadata,
        has_label=has_label,
        unknown_columns=resolved.unknown,
        dropped_columns=resolved.dropped,
        duplicate_raw_columns=resolved.duplicate_raw,
        whitespace_columns=resolved.whitespace,
        conflicts=resolved.conflicts,
        ready_for_training=(
            not blocking and has_label and "Timestamp" in used
        ),
        ready_for_runtime=(
            not blocking and not missing_metadata
        ),
    )


# ---------------------------------------------------------------------------
# Reading flow CSVs
# ---------------------------------------------------------------------------


def _read_csv(path: Path, *, nrows: int | None = None) -> pd.DataFrame:
    last_error: Exception | None = None
    for encoding in ("utf-8-sig", "latin-1"):
        try:
            return pd.read_csv(
                path, encoding=encoding, low_memory=False, nrows=nrows
            )
        except UnicodeDecodeError as exc:  # try next encoding
            last_error = exc
            continue
        except pd.errors.EmptyDataError as exc:
            raise EmptyFlowFileError(f"{path}: file has no header/data") from exc
        except (pd.errors.ParserError, ValueError) as exc:
            raise FeatureError(f"{path}: cannot parse CSV: {exc}") from exc
    raise FeatureError(f"{path}: cannot decode CSV ({last_error})")


def _strip_string_columns(df: pd.DataFrame) -> None:
    """Trim metadata/label values; numeric features are handled separately."""
    for col in df.columns:
        if col in CANONICAL_FEATURES:
            continue
        if pd.api.types.is_object_dtype(df[col]) or pd.api.types.is_string_dtype(df[col]):
            df[col] = df[col].map(
                lambda value: value.strip() if isinstance(value, str) else value
            )
            df[col] = df[col].replace("", pd.NA)


def read_flow_csv(
    path: str | Path,
    *,
    extra_aliases: Mapping[str, str] | None = None,
    ignored_columns: Iterable[str] = (),
    require_metadata: bool = False,
    require_label: bool = False,
    allow_extra_columns: bool = False,
    nrows: int | None = None,
) -> pd.DataFrame:
    """Read and normalise one flow CSV.

    Empty files, missing columns and unparseable CSVs raise a ``FeatureError``
    subclass.  Runtime callers (``detect.py``) are expected to log and skip
    the file rather than crash the loop.  ``nrows`` is for inspection/dry runs;
    training and evaluation must read the whole file.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Flow CSV not found: {p}")
    if not p.is_file():
        raise FeatureError(f"Flow CSV is not a file: {p}")
    if p.stat().st_size == 0:
        raise EmptyFlowFileError(f"{p}: file is empty (0 bytes)")

    df = _read_csv(p, nrows=nrows)
    if df.empty:
        raise EmptyFlowFileError(f"{p}: CSV contains a header but no data rows")

    df = normalize_columns(
        df,
        source=str(p),
        extra_aliases=extra_aliases,
        ignored_columns=ignored_columns,
        require_metadata=require_metadata,
        require_label=require_label,
        allow_extra_columns=allow_extra_columns,
    )
    _strip_string_columns(df)
    return df


# ---------------------------------------------------------------------------
# Numeric cleaning
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CleanStats:
    """Counts of values repaired during numeric cleaning (per column)."""

    non_numeric: Mapping[str, int] = field(default_factory=dict)
    infinite: Mapping[str, int] = field(default_factory=dict)
    negative: Mapping[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return (
            sum(self.non_numeric.values())
            + sum(self.infinite.values())
            + sum(self.negative.values())
        )

    def to_dict(self) -> dict[str, dict[str, int]]:
        return {
            "non_numeric": dict(self.non_numeric),
            "infinite": dict(self.infinite),
            "negative": dict(self.negative),
        }


def coerce_and_clean_features(
    df: pd.DataFrame,
    *,
    feature_columns: Sequence[str] = CANONICAL_FEATURES,
    allow_negative_features: Sequence[str] = ALLOW_NEGATIVE_FEATURES,
    source: str = "<memory>",
) -> tuple[pd.DataFrame, CleanStats]:
    """Coerce feature columns to float, turning inf/negative into NaN.

    Non-numeric strings are coerced to NaN with a warning (they are *not*
    silently replaced by 0).  A negative value is only kept for columns listed
    in ``allow_negative_features`` (CICFlowMeter's -1 window-size sentinel);
    elsewhere it is invalid and becomes NaN.
    """
    missing = [c for c in feature_columns if c not in df.columns]
    if missing:
        raise SchemaError(
            f"{source}: cannot clean features, missing column(s): "
            f"{', '.join(missing)}"
        )

    allowed = set(allow_negative_features)
    unknown_allowed = allowed - set(CANONICAL_FEATURES)
    if unknown_allowed:
        raise FeatureError(
            f"allow_negative_features contains unknown feature(s): "
            f"{', '.join(sorted(unknown_allowed))}"
        )

    out = df.copy()
    non_numeric: dict[str, int] = {}
    infinite: dict[str, int] = {}
    negative: dict[str, int] = {}

    for col in feature_columns:
        raw = out[col]
        numeric = pd.to_numeric(raw, errors="coerce").astype("float64")

        failed = raw.notna() & numeric.isna()
        if failed.any():
            non_numeric[col] = int(failed.sum())

        inf_mask = np.isinf(numeric.to_numpy(dtype="float64"))
        if inf_mask.any():
            infinite[col] = int(inf_mask.sum())
            numeric = numeric.mask(inf_mask)

        if col not in allowed:
            neg_mask = numeric.to_numpy(dtype="float64") < 0
            if neg_mask.any():
                negative[col] = int(neg_mask.sum())
                numeric = numeric.mask(neg_mask)

        out[col] = numeric

    stats = CleanStats(
        non_numeric=non_numeric,
        infinite=infinite,
        negative=negative,
    )
    if stats.total:
        logger.warning(
            "Flow feature values were repaired (non-numeric/inf/negative -> NaN)",
            extra={
                "source": source,
                "clean_stats": stats.to_dict(),
            },
        )
    return out, stats


# ---------------------------------------------------------------------------
# Shared preprocessor
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PreprocessorSettings:
    log1p: bool = False
    log1p_features: tuple[str, ...] = ()
    nan_policy: str = "impute_median"
    allow_negative_features: tuple[str, ...] = ALLOW_NEGATIVE_FEATURES

    def resolved_log1p_features(self) -> tuple[str, ...]:
        return self.log1p_features or DEFAULT_LOG1P_FEATURES

    def validate(self) -> None:
        if self.nan_policy not in {"impute_median", "drop"}:
            raise FeatureError(
                f"Unknown nan_policy {self.nan_policy!r}; "
                f"expected 'impute_median' or 'drop'"
            )
        unknown = set(self.log1p_features) - set(CANONICAL_FEATURES)
        if unknown:
            raise FeatureError(
                f"log1p_features contains unknown feature(s): {', '.join(sorted(unknown))}"
            )
        unknown_neg = set(self.allow_negative_features) - set(CANONICAL_FEATURES)
        if unknown_neg:
            raise FeatureError(
                f"allow_negative_features contains unknown feature(s): "
                f"{', '.join(sorted(unknown_neg))}"
            )
        if self.log1p:
            bad = set(self.resolved_log1p_features()) & set(
                self.allow_negative_features
            )
            if bad:
                raise FeatureError(
                    f"log1p cannot be applied to features that may be negative: "
                    f"{', '.join(sorted(bad))}"
                )


PREPROCESSOR_SCHEMA_VERSION = 1


@dataclass
class FlowPreprocessor:
    """Fitted median-imputation/log1p transformer.

    Fit it on benign training rows only.  Persist ``to_dict()`` inside the
    model artifact; all other phases must call ``from_dict`` and reuse the
    stored medians and feature order.
    """

    feature_columns: tuple[str, ...]
    medians: dict[str, float]
    settings: PreprocessorSettings = field(default_factory=PreprocessorSettings)
    schema_version: int = PREPROCESSOR_SCHEMA_VERSION

    @classmethod
    def fit(
        cls,
        df: pd.DataFrame,
        settings: PreprocessorSettings | None = None,
        *,
        feature_columns: Sequence[str] = CANONICAL_FEATURES,
        source: str = "<memory>",
    ) -> "FlowPreprocessor":
        settings = settings or PreprocessorSettings()
        settings.validate()
        columns = tuple(feature_columns)
        if not valid_model_feature_columns(columns):
            raise FeatureError(
                "FlowPreprocessor feature list must be either the canonical 76 "
                "features or the canonical + context feature list, in canonical order"
            )
        missing = [c for c in columns if c not in df.columns]
        if missing:
            raise SchemaError(
                f"{source}: cannot fit preprocessor, missing column(s): "
                f"{', '.join(missing)}"
            )
        if len(df) == 0:
            raise FeatureError(f"{source}: cannot fit preprocessor on zero rows")

        cleaned, _stats = coerce_and_clean_features(
            df,
            feature_columns=columns,
            allow_negative_features=settings.allow_negative_features,
            source=source,
        )

        medians: dict[str, float] = {}
        empty_features: list[str] = []
        for col in columns:
            finite = cleaned[col].dropna()
            if finite.empty:
                empty_features.append(col)
                continue
            median = float(finite.median())
            if not math.isfinite(median):
                empty_features.append(col)
            else:
                medians[col] = median
        if empty_features:
            raise FeatureError(
                f"{source}: feature(s) have no finite training values, cannot "
                f"compute median: {', '.join(empty_features)}"
            )

        logger.info(
            "Fitted flow preprocessor",
            extra={
                "source": source,
                "rows": int(len(df)),
                "features": len(columns),
                "log1p": settings.log1p,
                "nan_policy": settings.nan_policy,
            },
        )
        return cls(feature_columns=columns, medians=medians, settings=settings)

    def transform(
        self,
        df: pd.DataFrame,
        *,
        source: str = "<memory>",
    ) -> pd.DataFrame:
        """Apply the fitted preprocessing; returns features in canonical order."""
        self.settings.validate()
        self.check_feature_columns(df.columns)

        cleaned, stats = coerce_and_clean_features(
            df,
            feature_columns=self.feature_columns,
            allow_negative_features=self.settings.allow_negative_features,
            source=source,
        )
        X = cleaned.loc[:, list(self.feature_columns)].copy()

        if self.settings.nan_policy == "drop":
            before = len(X)
            X = X.loc[X.notna().all(axis=1)].copy()
            dropped = before - len(X)
            if dropped:
                logger.info(
                    "Dropped rows with remaining NaN features",
                    extra={"source": source, "dropped_rows": dropped},
                )
        else:
            X = X.fillna(self.medians)
            if X.isna().any().any():
                bad = [c for c in X.columns if X[c].isna().any()]
                raise FeatureError(
                    f"{source}: NaN values remain after median imputation in "
                    f"column(s): {', '.join(bad)}"
                )

        if self.settings.log1p:
            cols = [c for c in self.settings.resolved_log1p_features()]
            values = X.loc[:, cols].to_numpy(dtype="float64")
            if not np.isfinite(values).all():
                raise FeatureError(
                    f"{source}: non-finite value in log1p feature(s): "
                    f"{', '.join(cols)}"
                )
            if (values < 0).any():
                raise FeatureError(
                    f"{source}: negative value in log1p feature(s): "
                    f"{', '.join(cols)}"
                )
            X.loc[:, cols] = np.log1p(values)

        X = X.astype("float64")
        if not np.isfinite(X.to_numpy(dtype="float64")).all():
            raise FeatureError(f"{source}: non-finite values after preprocessing")

        if stats.total:
            logger.debug(
                "Preprocessor transform repaired values",
                extra={"source": source, "clean_stats": stats.to_dict()},
            )
        return X

    @classmethod
    def fit_transform(
        cls,
        df: pd.DataFrame,
        settings: PreprocessorSettings | None = None,
        *,
        feature_columns: Sequence[str] = CANONICAL_FEATURES,
        source: str = "<memory>",
    ) -> tuple["FlowPreprocessor", pd.DataFrame]:
        """Fit on ``df`` and return ``(fitted_preprocessor, transformed_frame)``."""
        fitted = cls.fit(
            df,
            settings=settings,
            feature_columns=feature_columns,
            source=source,
        )
        return fitted, fitted.transform(df, source=source)

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        expected_features: Sequence[str] | None = None,
    ) -> "FlowPreprocessor":
        if not isinstance(data, Mapping):
            raise FeatureError("Preprocessor artifact must be a mapping")
        version = data.get("schema_version")
        if version != PREPROCESSOR_SCHEMA_VERSION:
            raise FeatureError(
                f"Unsupported preprocessor schema_version {version!r}; "
                f"expected {PREPROCESSOR_SCHEMA_VERSION}"
            )
        columns = tuple(data.get("feature_columns", ()))
        if expected_features is not None:
            if columns != tuple(expected_features):
                raise FeatureError(
                    "Preprocessor feature list does not match the current code "
                    f"schema. Artifact has {len(columns)} features, code expects "
                    f"{len(expected_features)}. If the extractor/schema changed, "
                    "retrain the model."
                )
        elif not valid_model_feature_columns(columns):
            raise FeatureError(
                "Preprocessor feature list is not a valid model feature list "
                f"({len(columns)} columns). Retrain the model."
            )
        medians_raw = data.get("medians")
        if not isinstance(medians_raw, Mapping):
            raise FeatureError("Preprocessor artifact is missing a medians mapping")
        medians: dict[str, float] = {}
        for col in columns:
            if col not in medians_raw:
                raise FeatureError(f"Preprocessor artifact is missing median for {col!r}")
            try:
                value = float(medians_raw[col])
            except (TypeError, ValueError) as exc:
                raise FeatureError(
                    f"Preprocessor median for {col!r} is not numeric"
                ) from exc
            if not math.isfinite(value):
                raise FeatureError(f"Preprocessor median for {col!r} is not finite")
            medians[col] = value

        settings = PreprocessorSettings(
            log1p=bool(data.get("log1p", False)),
            log1p_features=tuple(data.get("log1p_features", ())),
            nan_policy=str(data.get("nan_policy", "impute_median")),
            allow_negative_features=tuple(
                data.get("allow_negative_features", ALLOW_NEGATIVE_FEATURES)
            ),
        )
        settings.validate()
        return cls(
            feature_columns=columns,
            medians=medians,
            settings=settings,
            schema_version=version,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "feature_columns": list(self.feature_columns),
            "medians": dict(self.medians),
            "log1p": self.settings.log1p,
            "log1p_features": list(self.settings.resolved_log1p_features()),
            "nan_policy": self.settings.nan_policy,
            "allow_negative_features": list(self.settings.allow_negative_features),
        }

    def check_feature_columns(self, columns: Iterable[str]) -> None:
        present = set(columns)
        missing = [c for c in self.feature_columns if c not in present]
        if missing:
            raise SchemaError(
                f"Cannot transform: missing feature column(s): {', '.join(missing)}"
            )

    def save(self, path: str | Path) -> None:
        import joblib

        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.to_dict(), p)

    @classmethod
    def load(cls, path: str | Path) -> "FlowPreprocessor":
        import joblib

        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Preprocessor artifact not found: {p}")
        return cls.from_dict(joblib.load(p))


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------

DEFAULT_TIMESTAMP_FORMATS: tuple[str, ...] = (
    "%d/%m/%Y %I:%M:%S %p",
    "%d/%m/%Y %I:%M %p",
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y-%m-%dT%H:%M:%S.%f",
)

_NA_TIMESTAMP_STRINGS = {"", "nan", "nat", "null", "none"}


@dataclass(frozen=True)
class TimestampSettings:
    source_timezone: str = "America/Moncton"
    dayfirst: bool = True
    formats: tuple[str, ...] = DEFAULT_TIMESTAMP_FORMATS
    ambiguous: str = "raise"

    def validate(self) -> None:
        try:
            ZoneInfo(self.source_timezone)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise TimestampError(
                f"Unknown source_timezone {self.source_timezone!r}"
            ) from exc
        if not self.formats:
            raise TimestampError("At least one timestamp format is required")
        if self.ambiguous not in {"raise", "NaT", "infer"}:
            raise TimestampError(
                f"ambiguous must be 'raise', 'NaT' or 'infer', got {self.ambiguous!r}"
            )


def _looks_like_epoch(numeric: pd.Series) -> bool:
    values = numeric.dropna().to_numpy(dtype="float64")
    if values.size == 0:
        return False
    median = float(np.median(np.abs(values)))
    # 1973-03-03 .. year 2286 in seconds is a generous sanity range.
    return 1e8 <= median <= 1e19


def _epoch_to_utc(numeric: pd.Series, *, source: str, on_error: str) -> pd.Series:
    values = pd.to_numeric(numeric, errors="coerce").astype("float64")
    finite = values.dropna().to_numpy(dtype="float64")
    if finite.size == 0:
        raise TimestampError(f"{source}: timestamp column contains no numeric values")
    magnitude = float(np.median(np.abs(finite)))
    if magnitude < 1e11:
        unit = "s"
    elif magnitude < 1e14:
        unit = "ms"
    elif magnitude < 1e17:
        unit = "us"
    else:
        unit = "ns"
    parsed = pd.to_datetime(values, unit=unit, utc=True, errors="coerce")
    bad = values.notna() & parsed.isna()
    if bad.any():
        if on_error == "raise":
            examples = values[bad].head(5).tolist()
            raise TimestampError(
                f"{source}: {int(bad.sum())} epoch timestamp(s) could not be "
                f"converted (unit={unit}); examples: {examples}"
            )
        logger.warning(
            "Some epoch timestamps could not be converted",
            extra={"source": source, "count": int(bad.sum()), "unit": unit},
        )
    return parsed


def _parse_datetime_strings(
    values: pd.Series,
    settings: TimestampSettings,
    *,
    source: str,
    on_error: str,
) -> pd.Series:
    result = pd.Series(pd.NaT, index=values.index, dtype="datetime64[ns]")
    remaining = values.notna()

    for fmt in settings.formats:
        mask = result.isna() & remaining
        if not mask.any():
            break
        parsed = pd.to_datetime(values[mask], format=fmt, errors="coerce")
        result.loc[mask] = parsed

    mask = result.isna() & remaining
    if mask.any():
        # Handles files where CICFlowMeter mixed e.g. "9:00" and "09:00:00".
        parsed = pd.to_datetime(
            values[mask],
            format="mixed",
            dayfirst=settings.dayfirst,
            errors="coerce",
        )
        result.loc[mask] = parsed

    bad = result.isna() & remaining
    if bad.any():
        if on_error == "raise":
            examples = values[bad].head(5).tolist()
            raise TimestampError(
                f"{source}: {int(bad.sum())} timestamp value(s) could not be "
                f"parsed; examples: {examples}. Check dataset.timestamp_formats "
                f"and dataset.dayfirst."
            )
        logger.warning(
            "Some timestamps could not be parsed",
            extra={"source": source, "count": int(bad.sum())},
        )
    return result


def parse_timestamps(
    values: Sequence[Any] | pd.Series,
    settings: TimestampSettings | None = None,
    *,
    source: str = "<memory>",
    on_error: str = "raise",
) -> pd.Series:
    """Parse timestamps to timezone-aware UTC ``datetime64[ns, UTC]``.

    Numeric epoch values (seconds/ms/us/ns) are auto-detected.  Naive
    date-time strings are interpreted in ``settings.source_timezone`` (the
    dataset was captured in local time, not UTC).  Ambiguous DST times raise by
    default rather than silently choosing an offset.
    """
    if on_error not in {"raise", "coerce"}:
        raise ValueError("on_error must be 'raise' or 'coerce'")
    settings = settings or TimestampSettings()
    settings.validate()

    s = pd.Series(values) if not isinstance(values, pd.Series) else values.copy()
    s = s.reset_index(drop=True)
    if s.empty:
        return pd.Series([], dtype="datetime64[ns, UTC]")

    if pd.api.types.is_datetime64_any_dtype(s):
        if isinstance(s.dtype, pd.DatetimeTZDtype):
            return s.dt.tz_convert("UTC")
        tz = ZoneInfo(settings.source_timezone)
        try:
            return s.dt.tz_localize(
                tz, ambiguous=settings.ambiguous, nonexistent=settings.ambiguous
            ).dt.tz_convert("UTC")
        except Exception as exc:
            raise TimestampError(
                f"{source}: cannot localise datetimes to "
                f"{settings.source_timezone}: {exc}"
            ) from exc

    if pd.api.types.is_numeric_dtype(s):
        return _epoch_to_utc(s, source=source, on_error=on_error)

    s = s.map(lambda value: value.strip() if isinstance(value, str) else value)
    normalized = s.map(
        lambda value: pd.NA
        if isinstance(value, str) and value.casefold() in _NA_TIMESTAMP_STRINGS
        else value
    )

    non_null = normalized.notna()
    numeric = pd.to_numeric(normalized, errors="coerce")
    if (
        non_null.any()
        and numeric.notna().sum() == non_null.sum()
        and _looks_like_epoch(numeric)
    ):
        return _epoch_to_utc(numeric, source=source, on_error=on_error)

    naive = _parse_datetime_strings(
        normalized, settings, source=source, on_error=on_error
    )
    tz = ZoneInfo(settings.source_timezone)
    try:
        localized = naive.dt.tz_localize(
            tz,
            ambiguous=settings.ambiguous,
            nonexistent=settings.ambiguous,
        )
    except Exception as exc:  # pandas raises several pytz/zoneinfo errors
        raise TimestampError(
            f"{source}: cannot localise timestamps to {settings.source_timezone}: {exc}"
        ) from exc
    return localized.dt.tz_convert("UTC")


def parse_timestamp_column(
    df: pd.DataFrame,
    column: str = "Timestamp",
    settings: TimestampSettings | None = None,
    *,
    source: str = "<memory>",
    on_error: str = "raise",
) -> pd.Series:
    if column not in df.columns:
        raise SchemaError(f"{source}: missing timestamp column {column!r}")
    parsed = parse_timestamps(
        df[column], settings, source=source, on_error=on_error
    )
    parsed.index = df.index
    return parsed


def flow_end_times(
    start_utc: pd.Series,
    duration_us: Sequence[Any] | pd.Series,
    *,
    source: str = "<memory>",
) -> pd.Series:
    """Compute ``flow_end_time = flow_start_time + Flow Duration (µs)``."""
    starts = pd.Series(start_utc) if not isinstance(start_utc, pd.Series) else start_utc
    if not isinstance(starts.dtype, pd.DatetimeTZDtype):
        raise TimestampError(f"{source}: flow start times must be timezone-aware")
    durations = pd.Series(duration_us) if not isinstance(duration_us, pd.Series) else duration_us
    if len(starts) != len(durations):
        raise FeatureError(
            f"{source}: start time and duration lengths differ "
            f"({len(starts)} vs {len(durations)})"
        )
    durations = pd.to_numeric(durations, errors="coerce").reset_index(drop=True)
    bad = durations.isna() | (durations < 0)
    if bad.any():
        examples = durations[bad].head(5).tolist()
        raise FeatureError(
            f"{source}: {int(bad.sum())} invalid Flow Duration value(s) "
            f"(must be finite, non-negative microseconds); examples: {examples}"
        )
    ends = starts.reset_index(drop=True) + pd.to_timedelta(durations, unit="us")
    ends.index = starts.index
    return ends


def utc_iso(values: Sequence[Any] | pd.Series) -> pd.Series:
    """Format UTC timestamps as ISO-8601 strings (``...Z``)."""
    s = pd.Series(values) if not isinstance(values, pd.Series) else values
    if not isinstance(s.dtype, pd.DatetimeTZDtype):
        raise TimestampError("utc_iso expects timezone-aware timestamps")
    utc = s.dt.tz_convert("UTC")
    formatted = utc.dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return formatted.astype(object).where(utc.notna(), None)


def local_weekdays(
    values: Sequence[Any] | pd.Series,
    source_timezone: str,
) -> pd.Series:
    """Return lowercase weekday names in the configured source timezone."""
    s = pd.Series(values) if not isinstance(values, pd.Series) else values
    if not isinstance(s.dtype, pd.DatetimeTZDtype):
        raise TimestampError("local_weekdays expects timezone-aware timestamps")
    local = s.dt.tz_convert(ZoneInfo(source_timezone))
    return local.dt.day_name().str.lower()


# ---------------------------------------------------------------------------
# Protocol
# ---------------------------------------------------------------------------


def normalize_protocol(
    values: Sequence[Any] | pd.Series,
    protocol_map: Mapping[Any, Any],
    *,
    source: str = "<memory>",
    strict: bool = True,
) -> pd.Series:
    """Normalise protocol names/numbers to a nullable integer series.

    ``protocol_map`` maps names such as ``TCP``/``UDP``/``ICMP`` and numeric
    strings to IANA protocol numbers.  Numeric values 0..255 are accepted as
    is; unknown names are an error in strict mode (runtime logs and skips the
    file containing them).
    """
    lookup: dict[str, int] = {}
    for name, number in protocol_map.items():
        try:
            value = int(number)
        except (TypeError, ValueError) as exc:
            raise ProtocolError(
                f"{source}: protocol_map value {number!r} for {name!r} is not an integer"
            ) from exc
        if not 0 <= value <= 255:
            raise ProtocolError(
                f"{source}: protocol number {value} for {name!r} is outside 0..255"
            )
        lookup[str(name).strip().casefold()] = value

    s = pd.Series(values) if not isinstance(values, pd.Series) else values
    result: list[Any] = []
    unknown: list[str] = []

    for value in s:
        if pd.isna(value):
            result.append(pd.NA)
            continue
        text = str(value).strip()
        key = text.casefold()
        if key in lookup:
            result.append(lookup[key])
            continue
        try:
            number = int(float(text))
            if not 0 <= number <= 255:
                raise ValueError
            result.append(number)
            continue
        except (TypeError, ValueError):
            unknown.append(text)
            result.append(pd.NA)

    if unknown:
        counts = pd.Series(unknown).value_counts().to_dict()
        message = (
            f"{source}: unknown protocol value(s): {counts}. Add them to "
            f"dataset.protocol_map."
        )
        if strict:
            raise ProtocolError(message)
        logger.warning(message)
    return pd.Series(result, index=s.index, dtype="Int64")


# ---------------------------------------------------------------------------
# Config adapters
# ---------------------------------------------------------------------------


def extra_aliases_from_config(config: Any) -> dict[str, str]:
    """Read ``dataset.column_aliases`` from an ``src.config.Config`` object."""
    aliases = config.get("dataset.column_aliases", {}) or {}
    if not isinstance(aliases, Mapping):
        raise SchemaError("dataset.column_aliases must be a mapping")
    return {str(k): str(v) for k, v in aliases.items()}


def ignored_columns_from_config(config: Any) -> tuple[str, ...]:
    values = config.get("dataset.ignored_columns", ()) or ()
    configured = tuple(str(v) for v in values)
    # Extra CICFlowMeter 4.0 columns are schema-only noise for the model and
    # must never change the feature vector or the config hash.
    return tuple(dict.fromkeys(configured + RUNTIME_IGNORED_COLUMNS))


def preprocessor_settings_from_config(config: Any) -> PreprocessorSettings:
    allow_negative = config.get(
        "preprocessing.allow_negative_features", ALLOW_NEGATIVE_FEATURES
    )
    settings = PreprocessorSettings(
        log1p=bool(config.get("preprocessing.log1p", False)),
        log1p_features=tuple(
            config.get("preprocessing.log1p_features", ()) or ()
        ),
        nan_policy=str(config.get("preprocessing.nan_policy", "impute_median")),
        allow_negative_features=tuple(allow_negative or ()),
    )
    settings.validate()
    return settings


def timestamp_settings_from_config(config: Any) -> TimestampSettings:
    formats = tuple(
        config.get("dataset.timestamp_formats", DEFAULT_TIMESTAMP_FORMATS)
        or DEFAULT_TIMESTAMP_FORMATS
    )
    settings = TimestampSettings(
        source_timezone=str(
            config.get("dataset.source_timezone", "America/Moncton")
        ),
        dayfirst=bool(config.get("dataset.dayfirst", True)),
        formats=formats,
        ambiguous=str(config.get("dataset.ambiguous_time", "raise")),
    )
    settings.validate()
    return settings


# ---------------------------------------------------------------------------
# Runtime / testbed timestamps
# ---------------------------------------------------------------------------
# ``dataset.source_timezone`` describes the CICIDS2017 training/evaluation
# dataset (America/Moncton).  It must NOT be reused for runtime CICFlowMeter
# output: the supported Engelen 4.0 build emits UTC timestamps, and the lab
# host usually runs in a different local timezone.  ``IDS_RUNTIME_TIMEZONE``
# overrides the timezone for runtime detection and testbed calibration/
# evaluation without touching ``config.yaml`` (and therefore without changing
# ``config.hash()``, which detect.py compares against the window metadata).

RUNTIME_TIMEZONE_ENV = "IDS_RUNTIME_TIMEZONE"
TESTBED_GROUND_TRUTH_TIMEZONE_ENV = "IDS_TESTBED_GROUND_TRUTH_TIMEZONE"
DEFAULT_RUNTIME_TIMEZONE = "UTC"


def _with_timezone(
    base: TimestampSettings,
    timezone: str,
    *,
    env_name: str,
) -> TimestampSettings:
    timezone = timezone.strip()
    if not timezone:
        return base
    settings = TimestampSettings(
        source_timezone=timezone,
        dayfirst=base.dayfirst,
        formats=base.formats,
        ambiguous=base.ambiguous,
    )
    try:
        settings.validate()
    except TimestampError as exc:
        raise TimestampError(
            f"Invalid {env_name}={timezone!r}: {exc}"
        ) from exc
    return settings


def runtime_timestamp_settings_from_config(config: Any) -> TimestampSettings:
    """Timestamp settings for CICFlowMeter runtime/testbed flow CSVs.

    The training config's ``dataset.source_timezone`` is intentionally NOT
    used here.  Runtime timestamps are interpreted in
    ``IDS_RUNTIME_TIMEZONE`` (default ``UTC``) and then converted to UTC by
    ``parse_timestamps``.  Set the variable to the extractor's timezone if a
    different CICFlowMeter build writes local time instead of UTC.
    """
    base = timestamp_settings_from_config(config)
    timezone = os.environ.get(RUNTIME_TIMEZONE_ENV, DEFAULT_RUNTIME_TIMEZONE)
    return _with_timezone(base, timezone, env_name=RUNTIME_TIMEZONE_ENV)


def ground_truth_timestamp_settings_from_config(
    config: Any,
) -> TimestampSettings:
    """Timestamp settings for naive ground-truth times in testbed evaluation.

    Defaults to the runtime timezone so flows and ground truth share one
    clock.  ``IDS_TESTBED_GROUND_TRUTH_TIMEZONE`` overrides it when the
    ground truth was recorded in a different timezone (ISO-8601 values with
    ``Z``/offset are always absolute and ignore this setting).
    """
    base = runtime_timestamp_settings_from_config(config)
    timezone = os.environ.get(TESTBED_GROUND_TRUTH_TIMEZONE_ENV)
    if timezone is None:
        return base
    return _with_timezone(
        base, timezone, env_name=TESTBED_GROUND_TRUTH_TIMEZONE_ENV
    )
