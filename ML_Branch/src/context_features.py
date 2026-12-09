"""Behavioural context features computed over tumbling time windows.

A single CICFlowMeter flow cannot distinguish a normal short TCP connection
from one connection of a port scan or one password guess.  For every flow we
aggregate the behaviour of all flows from the same source IP in the same
tumbling window (default 60 s):

* number of flows, unique destination IPs/ports, ports per flow;
* SYN/RST/FIN ratios, failed ratio, short/one-packet flow ratios;
* flow rate, mean bytes/packets/duration, bytes/second;
* counts for common brute-force service ports (21/22/23/3389).

Raw IPs/ports are used only as grouping/aggregation keys.  The model receives
only derived numeric columns, never identifiers.

Scope/limitation
----------------
The window is a tumbling wall-clock window (floor of the UTC timestamp), not a
persisted rolling history.  This matches the 60 s pcap/CSV batches used by the
runtime, but a window split across CSV file boundaries can under-count at the
edges.  This is intentional: it keeps training, evaluation and detect on the
same deterministic definition without a huge history state file.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Sequence

import numpy as np
import pandas as pd

from src.schema import (
    CANONICAL_FEATURES,
    CONTEXT_FEATURES,
    METADATA_COLUMNS,
    SERVICE_RATIO_FEATURES,
    WINDOW_CONTEXT_FEATURES,
    valid_model_feature_columns,
)

logger = logging.getLogger(__name__)

_SERVICE_PORTS = (21, 22, 23, 3389)
_REQUIRED_COLUMNS = (
    "Src IP",
    "Dst IP",
    "Dst Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "SYN Flag Count",
    "RST Flag Count",
    "FIN Flag Count",
)


class ContextFeatureError(ValueError):
    """Context features cannot be computed."""


@dataclass(frozen=True)
class ContextSettings:
    enabled: bool = False
    window_seconds: int = 60
    group_by: str = "Src IP"
    features: tuple[str, ...] = CONTEXT_FEATURES

    def validate(self) -> None:
        if not isinstance(self.window_seconds, int) or self.window_seconds <= 0:
            raise ContextFeatureError("context.window_seconds must be a positive integer")
        if self.group_by not in {"Src IP"}:
            raise ContextFeatureError(
                "context.group_by currently supports only 'Src IP'"
            )
        unknown = set(self.features) - set(CONTEXT_FEATURES)
        if unknown:
            raise ContextFeatureError(
                "context.features contains unknown feature(s): "
                + ", ".join(sorted(unknown))
            )
        if len(set(self.features)) != len(self.features):
            raise ContextFeatureError("context.features contains duplicate names")
        if self.features and set(self.features) != set(CONTEXT_FEATURES):
            raise ContextFeatureError(
                "context.features must be empty (all) or list all context features"
            )

    def selected_features(self) -> tuple[str, ...]:
        if not self.enabled:
            return ()
        selected = (
            tuple(feature for feature in CONTEXT_FEATURES if feature in self.features)
            if self.features
            else CONTEXT_FEATURES
        )
        return selected

    def model_features(self) -> tuple[str, ...]:
        columns = CANONICAL_FEATURES + self.selected_features()
        if not valid_model_feature_columns(columns):
            raise ContextFeatureError(
                "Invalid model feature list from context configuration"
            )
        return columns


def context_settings_from_config(config: Any) -> ContextSettings:
    enabled = bool(config.get("context.enabled", False))
    window = config.get("context.window_seconds", 60)
    group_by = str(config.get("context.group_by", "Src IP"))
    configured = config.get("context.features", ()) or ()
    if isinstance(configured, str):
        raise ContextFeatureError("context.features must be a list")
    features = tuple(str(value) for value in configured)
    settings = ContextSettings(
        enabled=enabled,
        window_seconds=int(window),
        group_by=group_by,
        features=features or CONTEXT_FEATURES,
    )
    settings.validate()
    return settings


def model_feature_columns(settings: ContextSettings) -> tuple[str, ...]:
    return settings.model_features()


def _numeric(frame: pd.DataFrame, column: str) -> pd.Series:
    values = (
        pd.to_numeric(frame[column], errors="coerce")
        .astype("float64")
        .replace([np.inf, -np.inf], np.nan)
        .fillna(0.0)
    )
    return values.clip(lower=0.0)


def compute_context_features(
    frame: pd.DataFrame,
    timestamps: pd.Series,
    settings: ContextSettings,
    *,
    include_service_ratios: bool = False,
    source: str = "<memory>",
) -> pd.DataFrame:
    """Return one context-feature row per input row (same index/order).

    ``include_service_ratios=True`` also returns the four service-port ratio
    columns used by the window-level behavioural models.
    """
    settings.validate()
    selected = (
        WINDOW_CONTEXT_FEATURES
        if include_service_ratios
        else settings.selected_features()
    )
    if not settings.enabled or not selected:
        return pd.DataFrame(index=frame.index)

    missing = [column for column in _REQUIRED_COLUMNS if column not in frame.columns]
    if missing:
        raise ContextFeatureError(
            f"{source}: missing column(s) for context features: {', '.join(missing)}"
        )
    if not isinstance(timestamps, pd.Series):
        timestamps = pd.Series(timestamps)
    if len(timestamps) != len(frame):
        raise ContextFeatureError(
            f"{source}: timestamps length {len(timestamps)} != frame length {len(frame)}"
        )
    if not isinstance(timestamps.dtype, pd.DatetimeTZDtype):
        raise ContextFeatureError(
            f"{source}: context timestamps must be timezone-aware"
        )
    timestamps = timestamps.reset_index(drop=True)
    frame_reset = frame.reset_index(drop=True)

    window = int(settings.window_seconds)
    source_ip = frame_reset["Src IP"].astype(str).str.strip()
    bucket = timestamps.dt.floor(f"{window}s")

    duration = _numeric(frame_reset, "Flow Duration")
    fwd_pkts = _numeric(frame_reset, "Total Fwd Packets")
    bwd_pkts = _numeric(frame_reset, "Total Backward Packets")
    fwd_bytes = _numeric(frame_reset, "Total Length of Fwd Packets")
    bwd_bytes = _numeric(frame_reset, "Total Length of Bwd Packets")
    syn = _numeric(frame_reset, "SYN Flag Count")
    rst = _numeric(frame_reset, "RST Flag Count")
    fin = _numeric(frame_reset, "FIN Flag Count")
    dst_port = pd.to_numeric(frame_reset["Dst Port"], errors="coerce").fillna(-1)
    dst_ip = frame_reset["Dst IP"].astype(str).str.strip()
    packets = fwd_pkts + bwd_pkts
    byte_count = fwd_bytes + bwd_bytes

    work = pd.DataFrame(
        {
            "_src": source_ip,
            "_bucket": bucket,
            "_dst_ip": dst_ip,
            "_dst_port": dst_port,
            "_syn": syn,
            "_rst": rst,
            "_fin": fin,
            "_short": (duration < 1_000_000.0).astype("float64"),
            "_one_packet": (packets <= 1.0).astype("float64"),
            "_bytes": byte_count,
            "_packets": packets,
            "_duration": duration,
            "_p21": (dst_port == 21).astype("float64"),
            "_p22": (dst_port == 22).astype("float64"),
            "_p23": (dst_port == 23).astype("float64"),
            "_p3389": (dst_port == 3389).astype("float64"),
        },
        index=frame_reset.index,
    )

    grouped = work.groupby(["_src", "_bucket"], sort=False, dropna=True)
    aggregated = grouped.agg(
        n=("_src", "size"),
        unique_ips=("_dst_ip", "nunique"),
        unique_ports=("_dst_port", "nunique"),
        syn=("_syn", "sum"),
        rst=("_rst", "sum"),
        fin=("_fin", "sum"),
        short=("_short", "sum"),
        one_packet=("_one_packet", "sum"),
        bytes=("_bytes", "sum"),
        packets=("_packets", "sum"),
        duration=("_duration", "sum"),
        p21=("_p21", "sum"),
        p22=("_p22", "sum"),
        p23=("_p23", "sum"),
        p3389=("_p3389", "sum"),
    )
    n = aggregated["n"].clip(lower=1.0)
    values = pd.DataFrame(index=aggregated.index)
    values["ctx_flow_count_60s"] = aggregated["n"]
    values["ctx_unique_dst_ips_60s"] = aggregated["unique_ips"]
    values["ctx_unique_dst_ports_60s"] = aggregated["unique_ports"]
    values["ctx_unique_ports_per_flow_60s"] = aggregated["unique_ports"] / n
    values["ctx_syn_count_60s"] = aggregated["syn"]
    values["ctx_syn_ratio_60s"] = aggregated["syn"] / n
    values["ctx_rst_ratio_60s"] = aggregated["rst"] / n
    values["ctx_fin_ratio_60s"] = aggregated["fin"] / n
    values["ctx_short_flow_ratio_60s"] = aggregated["short"] / n
    values["ctx_one_packet_flow_ratio_60s"] = aggregated["one_packet"] / n
    values["ctx_failed_ratio_60s"] = aggregated["rst"] / aggregated["syn"].clip(lower=1.0)
    values["ctx_flow_rate_60s"] = aggregated["n"] / window
    values["ctx_mean_bytes_per_flow_60s"] = aggregated["bytes"] / n
    values["ctx_mean_packets_per_flow_60s"] = aggregated["packets"] / n
    values["ctx_mean_duration_60s"] = aggregated["duration"] / n
    values["ctx_bytes_per_second_60s"] = aggregated["bytes"] / window
    values["ctx_port_21_count_60s"] = aggregated["p21"]
    values["ctx_port_22_count_60s"] = aggregated["p22"]
    values["ctx_port_23_count_60s"] = aggregated["p23"]
    values["ctx_port_3389_count_60s"] = aggregated["p3389"]
    values["ctx_port_21_ratio_60s"] = aggregated["p21"] / n
    values["ctx_port_22_ratio_60s"] = aggregated["p22"] / n
    values["ctx_port_23_ratio_60s"] = aggregated["p23"] / n
    values["ctx_port_3389_ratio_60s"] = aggregated["p3389"] / n
    values = values.loc[:, list(selected)]

    keys = pd.MultiIndex.from_arrays(
        [work["_src"], work["_bucket"]], names=["_src", "_bucket"]
    )
    result = values.reindex(keys)
    result.index = frame.index
    if result.isna().any().any():
        missing_rows = int(result.isna().any(axis=1).sum())
        logger.warning(
            "Some context rows have no window aggregate (missing timestamp/src)",
            extra={"source": source, "rows": missing_rows},
        )
    return result
