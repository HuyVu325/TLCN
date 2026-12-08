"""Configuration loading, validation and config hashing.

Every tunable lives in ``config.yaml``.  Paths are resolved relative to the
config file's directory, not the current working directory, so commands behave
the same when launched from anywhere.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Mapping
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from src.schema import ALL_CANONICAL_COLUMNS, CANONICAL_FEATURES, CONTEXT_FEATURES

_MISSING = object()

WEEKDAYS: tuple[str, ...] = (
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
)


class ConfigError(ValueError):
    """Invalid or missing configuration."""


class Config:
    """Read-only wrapper around the YAML mapping with dotted-key access."""

    def __init__(self, data: Mapping[str, Any], config_path: str | Path):
        if not isinstance(data, Mapping):
            raise ConfigError("config.yaml must contain a YAML mapping at the top level")
        self._data: dict[str, Any] = copy.deepcopy(dict(data))
        self.config_path = Path(config_path).resolve()
        self.root = self.config_path.parent

    # -- access -----------------------------------------------------------
    def get(self, key: str, default: Any = _MISSING) -> Any:
        node: Any = self._data
        for part in key.split("."):
            if not isinstance(node, Mapping) or part not in node:
                if default is _MISSING:
                    raise ConfigError(f"Missing required config key: {key!r}")
                return default
            node = node[part]
        return node

    def require(self, key: str) -> Any:
        return self.get(key)

    def section(self, key: str) -> Mapping[str, Any]:
        value = self.get(key)
        if not isinstance(value, Mapping):
            raise ConfigError(f"Config key {key!r} must be a mapping")
        return value

    def resolve_path(self, key: str) -> Path:
        value = self.get(key)
        if value is None or str(value).strip() == "":
            raise ConfigError(f"Path config key {key!r} is empty")
        path = Path(str(value)).expanduser()
        if not path.is_absolute():
            path = self.root / path
        return path.resolve()

    def as_dict(self) -> dict[str, Any]:
        return copy.deepcopy(self._data)

    # -- fingerprinting ---------------------------------------------------
    def hash(self) -> str:
        payload = json.dumps(
            self._data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return f"Config(path={str(self.config_path)!r})"


def load_config(path: str | Path = "config.yaml") -> Config:
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = (Path.cwd() / p).resolve()
    if not p.exists():
        raise ConfigError(
            f"Config file not found: {p}. Run commands from the project root "
            f"or pass --config /path/to/config.yaml."
        )
    try:
        with p.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Cannot parse YAML config {p}: {exc}") from exc
    if data is None:
        raise ConfigError(f"Config file is empty: {p}")
    config = Config(data, p)
    validate_config(config)
    return config


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _expect_mapping(config: Config, key: str) -> Mapping[str, Any]:
    value = config.get(key)
    if not isinstance(value, Mapping):
        raise ConfigError(f"{key} must be a mapping")
    return value


def _expect_list(config: Config, key: str) -> list[Any]:
    value = config.get(key)
    if not isinstance(value, list):
        raise ConfigError(f"{key} must be a list")
    return value


def _expect_str(config: Config, key: str, *, allow_none: bool = False) -> str | None:
    value = config.get(key)
    if value is None and allow_none:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{key} must be a non-empty string")
    return value


def _expect_bool(config: Config, key: str) -> bool:
    value = config.get(key)
    if not isinstance(value, bool):
        raise ConfigError(f"{key} must be true or false")
    return value


def _expect_int(config: Config, key: str, *, minimum: int | None = None) -> int:
    value = config.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{key} must be an integer")
    if minimum is not None and value < minimum:
        raise ConfigError(f"{key} must be >= {minimum}")
    return value


def _expect_number(
    config: Config,
    key: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
    inclusive_min: bool = True,
    inclusive_max: bool = False,
) -> float:
    value = config.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{key} must be a number")
    number = float(value)
    if minimum is not None:
        if inclusive_min and number < minimum:
            raise ConfigError(f"{key} must be >= {minimum}")
        if not inclusive_min and number <= minimum:
            raise ConfigError(f"{key} must be > {minimum}")
    if maximum is not None:
        if inclusive_max and number > maximum:
            raise ConfigError(f"{key} must be <= {maximum}")
        if not inclusive_max and number >= maximum:
            raise ConfigError(f"{key} must be < {maximum}")
    return number


def _is_bool(value: Any) -> bool:
    return isinstance(value, bool)


def validate_config(config: Config) -> None:
    """Validate structure and value ranges; raise ``ConfigError`` on failure."""
    # -- paths ------------------------------------------------------------
    path_keys = (
        "paths.raw_dir",
        "paths.day_map",
        "paths.manifest",
        "paths.processed_dir",
        "paths.models_dir",
        "paths.reports_dir",
        "paths.runtime_flows_dir",
        "paths.runtime_pcap_dir",
        "paths.train_pcap_dir",
        "paths.train_flows_dir",
        "paths.train_flows_manifest",
        "paths.testbed_raw_dir",
        "paths.testbed_processed_dir",
        "paths.testbed_flows",
        "paths.testbed_ground_truth",
        "paths.testbed_split",
        "paths.testbed_calibrate_flows",
        "paths.testbed_heldout_flows",
    )
    for key in path_keys:
        _expect_str(config, key)

    # -- dataset ----------------------------------------------------------
    source_timezone = _expect_str(config, "dataset.source_timezone")
    try:
        ZoneInfo(str(source_timezone))
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigError(
            f"dataset.source_timezone is not a valid IANA timezone: "
            f"{source_timezone!r}"
        ) from exc
    _expect_bool(config, "dataset.dayfirst")
    _expect_str(config, "dataset.label_column")
    _expect_str(config, "dataset.timestamp_column")

    benign = _expect_list(config, "dataset.benign_labels")
    if not benign or any(not isinstance(v, str) or not v.strip() for v in benign):
        raise ConfigError("dataset.benign_labels must be a non-empty list of strings")

    attack_mapping = _expect_mapping(config, "dataset.attack_mapping")
    for raw, category in attack_mapping.items():
        if not isinstance(raw, str) or not raw.strip():
            raise ConfigError("dataset.attack_mapping keys must be non-empty strings")
        if not isinstance(category, str) or not category.strip():
            raise ConfigError(
                f"dataset.attack_mapping[{raw!r}] must be a non-empty string"
            )
        if category.strip().casefold() == "benign":
            raise ConfigError(
                f"dataset.attack_mapping[{raw!r}] cannot map to BENIGN"
            )
    _expect_bool(config, "dataset.strict_labels")

    formats = _expect_list(config, "dataset.timestamp_formats")
    if not formats or any(not isinstance(v, str) or not v for v in formats):
        raise ConfigError("dataset.timestamp_formats must be a non-empty list of strings")
    ambiguous = _expect_str(config, "dataset.ambiguous_time")
    if ambiguous not in {"raise", "NaT", "infer"}:
        raise ConfigError(
            "dataset.ambiguous_time must be 'raise', 'NaT' or 'infer'"
        )

    protocol_map = _expect_mapping(config, "dataset.protocol_map")
    if not protocol_map:
        raise ConfigError("dataset.protocol_map must not be empty")

    aliases = _expect_mapping(config, "dataset.column_aliases")
    for raw, canonical in aliases.items():
        if not isinstance(raw, str) or not raw.strip():
            raise ConfigError("dataset.column_aliases keys must be non-empty strings")
        if canonical not in ALL_CANONICAL_COLUMNS:
            raise ConfigError(
                f"dataset.column_aliases[{raw!r}] -> {canonical!r} is not a "
                f"canonical column"
            )

    ignored = _expect_list(config, "dataset.ignored_columns")
    if any(not isinstance(v, str) or not v for v in ignored):
        raise ConfigError("dataset.ignored_columns must be a list of strings")
    canonical_keys = {c.casefold() for c in ALL_CANONICAL_COLUMNS}
    ignored_canonical = [v for v in ignored if v.strip().casefold() in canonical_keys]
    if ignored_canonical:
        raise ConfigError(
            "dataset.ignored_columns contains canonical column(s): "
            + ", ".join(ignored_canonical)
        )

    # -- context features -------------------------------------------------
    _expect_bool(config, "context.enabled")
    _expect_int(config, "context.window_seconds", minimum=1)
    group_by = _expect_str(config, "context.group_by")
    if group_by != "Src IP":
        raise ConfigError("context.group_by currently supports only 'Src IP'")
    context_features = _expect_list(config, "context.features")
    unknown_context = set(context_features) - set(CONTEXT_FEATURES)
    if unknown_context:
        raise ConfigError(
            "context.features contains unknown feature(s): "
            + ", ".join(sorted(unknown_context))
        )
    if context_features and set(context_features) != set(CONTEXT_FEATURES):
        raise ConfigError(
            "context.features must be empty (all) or list all CONTEXT_FEATURES"
        )

    # -- preprocessing ----------------------------------------------------
    _expect_bool(config, "preprocessing.log1p")
    log1p_features = _expect_list(config, "preprocessing.log1p_features")
    unknown_log1p = set(log1p_features) - set(CANONICAL_FEATURES)
    if unknown_log1p:
        raise ConfigError(
            "preprocessing.log1p_features contains unknown feature(s): "
            + ", ".join(sorted(unknown_log1p))
        )
    nan_policy = _expect_str(config, "preprocessing.nan_policy")
    if nan_policy not in {"impute_median", "drop"}:
        raise ConfigError(
            "preprocessing.nan_policy must be 'impute_median' or 'drop'"
        )
    allow_negative = _expect_list(config, "preprocessing.allow_negative_features")
    unknown_negative = set(allow_negative) - set(CANONICAL_FEATURES)
    if unknown_negative:
        raise ConfigError(
            "preprocessing.allow_negative_features contains unknown feature(s): "
            + ", ".join(sorted(unknown_negative))
        )
    _expect_bool(config, "preprocessing.allow_extra_columns")

    # -- splits -----------------------------------------------------------
    _expect_number(
        config, "split.validation_fraction", minimum=0.0, maximum=1.0, inclusive_min=False
    )
    _expect_number(
        config,
        "split.testbed_calibration_fraction",
        minimum=0.0,
        maximum=1.0,
        inclusive_min=False,
    )

    # -- training ---------------------------------------------------------
    mode = _expect_str(config, "train.mode")
    if str(mode).upper() not in {"A", "B"}:
        raise ConfigError("train.mode must be 'A' or 'B'")
    train_day = str(_expect_str(config, "train.day")).lower()
    if train_day not in WEEKDAYS:
        raise ConfigError(
            f"train.day must be one of {', '.join(WEEKDAYS)}"
        )
    _expect_bool(config, "train.benign_only")

    # -- model ------------------------------------------------------------
    _expect_int(config, "model.n_estimators", minimum=1)
    max_samples = config.get("model.max_samples")
    if max_samples != "auto":
        if isinstance(max_samples, bool) or not isinstance(max_samples, int):
            raise ConfigError("model.max_samples must be a positive integer or 'auto'")
        if max_samples < 1:
            raise ConfigError("model.max_samples must be >= 1")
    _expect_int(config, "model.random_state")
    n_jobs = _expect_int(config, "model.n_jobs")
    if n_jobs == 0:
        raise ConfigError("model.n_jobs must not be 0")

    # -- threshold (P) ----------------------------------------------------
    _expect_number(
        config,
        "threshold.percentile",
        minimum=0.0,
        maximum=100.0,
        inclusive_min=False,
    )

    # -- window model -----------------------------------------------------
    _expect_bool(config, "window_model.enabled")
    _expect_number(
        config,
        "window_model.volume_percentile",
        minimum=0.0,
        maximum=100.0,
        inclusive_min=False,
    )
    _expect_number(
        config,
        "window_model.service_percentile",
        minimum=0.0,
        maximum=100.0,
        inclusive_min=False,
    )
    _expect_int(config, "window_model.n_estimators", minimum=1)
    window_max_samples = config.get("window_model.max_samples")
    if window_max_samples != "auto":
        if isinstance(window_max_samples, bool) or not isinstance(
            window_max_samples, int
        ):
            raise ConfigError(
                "window_model.max_samples must be a positive integer or 'auto'"
            )
        if window_max_samples < 1:
            raise ConfigError("window_model.max_samples must be >= 1")
    _expect_int(config, "window_model.random_state")
    window_n_jobs = _expect_int(config, "window_model.n_jobs")
    if window_n_jobs == 0:
        raise ConfigError("window_model.n_jobs must not be 0")

    # -- extractor --------------------------------------------------------
    _expect_str(config, "extractor.path", allow_none=True)
    _expect_str(config, "extractor.command", allow_none=True)
    _expect_str(config, "extractor.version", allow_none=True)
    _expect_number(config, "extractor.rotation_seconds", minimum=0.0, inclusive_min=False)
    _expect_number(config, "extractor.grace_seconds", minimum=0.0)
    _expect_bool(config, "extractor.use_pcapfix")
    _expect_str(config, "extractor.pcapfix_path")
    _expect_str(config, "extractor.pcapfix_command")
    _expect_bool(config, "extractor.use_reordercap")
    _expect_str(config, "extractor.reordercap_path")
    _expect_str(config, "extractor.reordercap_command")
    _expect_str(config, "extractor.editcap_path")
    _expect_number(
        config, "extractor.editcap_interval_seconds", minimum=0.0, inclusive_min=False
    )
    _expect_str(config, "extractor.state_file")
    _expect_number(config, "extractor.min_stable_seconds", minimum=0.0)
    _expect_number(config, "extractor.timeout_seconds", minimum=0.0, inclusive_min=False)
    _expect_str(config, "extractor.version_command", allow_none=True)
    _expect_str(config, "extractor.output_glob")

    # -- runtime ----------------------------------------------------------
    _expect_number(config, "runtime.poll_interval_seconds", minimum=0.0, inclusive_min=False)
    _expect_number(config, "runtime.stable_file_seconds", minimum=0.0)
    _expect_bool(config, "runtime.write_all_scores")
    _expect_str(config, "runtime.state_file")
    _expect_str(config, "runtime.timings_file")
    _expect_str(config, "runtime.spool_dir")

    # -- Elasticsearch ----------------------------------------------------
    hosts = _expect_list(config, "elasticsearch.hosts")
    if not hosts or any(not isinstance(v, str) or not v.startswith(("http://", "https://")) for v in hosts):
        raise ConfigError(
            "elasticsearch.hosts must be a non-empty list of http(s) URLs"
        )
    for key in ("elasticsearch.username", "elasticsearch.password",
                "elasticsearch.api_key", "elasticsearch.ca_certs"):
        _expect_str(config, key, allow_none=True)
    _expect_bool(config, "elasticsearch.verify_certs")
    _expect_number(config, "elasticsearch.request_timeout_seconds", minimum=0.0, inclusive_min=False)
    _expect_int(config, "elasticsearch.max_retries", minimum=0)
    _expect_int(config, "elasticsearch.bulk_chunk_size", minimum=1)
    _expect_str(config, "elasticsearch.alerts_index")
    _expect_str(config, "elasticsearch.flows_index")
    _expect_str(config, "elasticsearch.ilm_policy")
    _expect_bool(config, "elasticsearch.index_date_suffix")
    _expect_int(config, "elasticsearch.number_of_shards", minimum=1)
    _expect_int(config, "elasticsearch.number_of_replicas", minimum=0)
    _expect_int(config, "elasticsearch.ilm_min_age_days", minimum=1)
    _expect_int(config, "elasticsearch.retry.max_attempts", minimum=1)
    initial = _expect_number(
        config, "elasticsearch.retry.initial_backoff_seconds", minimum=0.0, inclusive_min=False
    )
    maximum = _expect_number(
        config, "elasticsearch.retry.max_backoff_seconds", minimum=0.0, inclusive_min=False
    )
    if maximum < initial:
        raise ConfigError(
            "elasticsearch.retry.max_backoff_seconds must be >= initial_backoff_seconds"
        )

    # -- evaluation -------------------------------------------------------
    percentiles = _expect_list(config, "evaluation.p_percentiles")
    if not percentiles or any(
        isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 < float(v) < 100
        for v in percentiles
    ):
        raise ConfigError(
            "evaluation.p_percentiles must be a non-empty list of numbers in (0, 100)"
        )
    _expect_number(config, "evaluation.fpr_warning_multiplier", minimum=1.0)
    _expect_number(
        config,
        "evaluation.low_recall_warning",
        minimum=0.0,
        maximum=1.0,
        inclusive_max=True,
    )
    _expect_int(config, "evaluation.min_attack_flows_for_warning", minimum=1)
    _expect_number(config, "evaluation.ambiguous_margin_seconds", minimum=0.0)

    testbed_mapping = _expect_mapping(config, "testbed.attack_type_mapping")
    for raw, category in testbed_mapping.items():
        if not isinstance(raw, str) or not raw.strip():
            raise ConfigError(
                "testbed.attack_type_mapping keys must be non-empty strings"
            )
        if not isinstance(category, str) or not category.strip():
            raise ConfigError(
                f"testbed.attack_type_mapping[{raw!r}] must be a non-empty string"
            )

    # raw data is read-only: no output may live inside raw_dir
    raw_dir = config.resolve_path("paths.raw_dir")
    output_keys = (
        "paths.processed_dir",
        "paths.train_flows_dir",
        "paths.train_flows_manifest",
        "paths.models_dir",
        "paths.reports_dir",
        "paths.runtime_flows_dir",
        "paths.testbed_processed_dir",
        "paths.testbed_split",
        "paths.testbed_calibrate_flows",
        "paths.testbed_heldout_flows",
        "runtime.state_file",
        "runtime.timings_file",
        "runtime.spool_dir",
        "extractor.state_file",
    )
    for key in output_keys:
        output = config.resolve_path(key)
        if output == raw_dir or raw_dir in output.parents:
            raise ConfigError(
                f"{key} ({output}) must not be inside paths.raw_dir ({raw_dir}); "
                f"raw data is read-only"
            )
    testbed_raw = config.resolve_path("paths.testbed_raw_dir")
    testbed_outputs = (
        "paths.testbed_processed_dir",
        "paths.testbed_split",
        "paths.testbed_calibrate_flows",
        "paths.testbed_heldout_flows",
    )
    for key in testbed_outputs:
        output = config.resolve_path(key)
        if output == testbed_raw or testbed_raw in output.parents:
            raise ConfigError(
                f"{key} ({output}) must not be inside paths.testbed_raw_dir "
                f"({testbed_raw}); raw data is read-only"
            )


# ---------------------------------------------------------------------------
# Directory helpers
# ---------------------------------------------------------------------------


def ensure_project_dirs(config: Config) -> dict[str, Path]:
    """Create writable directories derived from config; return them by key."""
    keys = (
        "paths.processed_dir",
        "paths.models_dir",
        "paths.reports_dir",
        "paths.runtime_flows_dir",
        "paths.runtime_pcap_dir",
        "paths.train_flows_dir",
        "paths.testbed_processed_dir",
        "runtime.spool_dir",
    )
    created: dict[str, Path] = {}
    for key in keys:
        path = config.resolve_path(key)
        path.mkdir(parents=True, exist_ok=True)
        created[key] = path

    for key in (
        "paths.train_flows_manifest",
        "runtime.state_file",
        "runtime.timings_file",
        "extractor.state_file",
    ):
        file_path = config.resolve_path(key)
        file_path.parent.mkdir(parents=True, exist_ok=True)
        created[key] = file_path
    return created


# ---------------------------------------------------------------------------
# Elasticsearch connection settings (env overrides, no hard-coded host)
# ---------------------------------------------------------------------------


def es_client_settings(config: Config) -> dict[str, Any]:
    """Build elasticsearch-py 8.x client kwargs from config + environment.

    Environment variables take precedence:
    ``ELASTICSEARCH_HOSTS`` (comma separated) or ``ES_HOST``,
    ``ELASTICSEARCH_USERNAME``, ``ELASTICSEARCH_PASSWORD``,
    ``ELASTICSEARCH_API_KEY`` and ``ELASTICSEARCH_VERIFY_CERTS``.
    """
    env = os.environ
    hosts_env = env.get("ELASTICSEARCH_HOSTS") or env.get("ES_HOST")
    if hosts_env:
        hosts = [h.strip() for h in hosts_env.split(",") if h.strip()]
    else:
        hosts = [str(h).strip() for h in config.get("elasticsearch.hosts")]

    username = env.get("ELASTICSEARCH_USERNAME") or config.get("elasticsearch.username")
    password = env.get("ELASTICSEARCH_PASSWORD") or config.get("elasticsearch.password")
    api_key = env.get("ELASTICSEARCH_API_KEY") or config.get("elasticsearch.api_key")

    verify_raw = env.get("ELASTICSEARCH_VERIFY_CERTS")
    if verify_raw is None:
        verify_certs = bool(config.get("elasticsearch.verify_certs"))
    else:
        verify_certs = verify_raw.strip().lower() in {"1", "true", "yes", "on"}

    kwargs: dict[str, Any] = {
        "hosts": hosts,
        "verify_certs": verify_certs,
        "request_timeout": float(config.get("elasticsearch.request_timeout_seconds")),
        "max_retries": int(config.get("elasticsearch.max_retries")),
    }
    if username:
        kwargs["basic_auth"] = (username, password or "")
    if api_key:
        kwargs["api_key"] = api_key
    ca_certs = config.get("elasticsearch.ca_certs")
    if ca_certs:
        kwargs["ca_certs"] = str(ca_certs)
    return kwargs
