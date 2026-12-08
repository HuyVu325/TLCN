from __future__ import annotations

import pandas as pd
import pytest

from src.config import load_config
from src.context_features import (
    ContextFeatureError,
    ContextSettings,
    compute_context_features,
    context_settings_from_config,
    model_feature_columns,
)
from src.schema import CANONICAL_FEATURES, CONTEXT_FEATURES, SERVICE_RATIO_FEATURES
from src.synthetic import synthetic_flows


def _frame():
    frame = synthetic_flows(12, seed=501, labels={"BENIGN": 12}, day="monday")
    timestamps = pd.Series(
        pd.to_datetime(
            [f"2017-07-03T10:00:{index:02d}Z" for index in range(12)],
            utc=True,
        )
    )
    # Source A: 8 flows over 8 destination ports; source B: 4 flows on port 22.
    frame["Src IP"] = "10.0.0.1"
    frame.loc[:7, "Dst Port"] = list(range(1000, 1008))
    frame.loc[:7, "Src IP"] = "10.0.0.1"
    frame.loc[8:, "Src IP"] = "10.0.0.2"
    frame.loc[8:, "Dst Port"] = 22
    frame.loc[:, "SYN Flag Count"] = 1
    frame.loc[:, "RST Flag Count"] = 0
    frame.loc[0, "RST Flag Count"] = 1
    return frame, timestamps


def test_context_features_aggregate_behaviour_by_source_and_window():
    frame, timestamps = _frame()
    settings = ContextSettings(enabled=True, window_seconds=60)
    context = compute_context_features(frame, timestamps, settings)

    assert list(context.columns) == list(CONTEXT_FEATURES)
    assert context.loc[0, "ctx_flow_count_60s"] == 8
    assert context.loc[0, "ctx_unique_dst_ports_60s"] == 8
    assert context.loc[8, "ctx_flow_count_60s"] == 4
    assert context.loc[8, "ctx_unique_dst_ports_60s"] == 1
    assert context.loc[0, "ctx_port_22_count_60s"] == 0
    assert context.loc[8, "ctx_port_22_count_60s"] == 4
    assert context.loc[0, "ctx_syn_ratio_60s"] == 1.0
    assert context.loc[0, "ctx_rst_ratio_60s"] == pytest.approx(1 / 8)
    assert context.loc[8, "ctx_unique_ports_per_flow_60s"] == pytest.approx(0.25)
    assert not set(context.columns) & {"Src IP", "Dst IP", "Dst Port"}


def test_context_features_are_split_by_window():
    frame, timestamps = _frame()
    timestamps = timestamps.copy()
    timestamps.iloc[6:] = timestamps.iloc[6:] + pd.Timedelta(seconds=61)
    context = compute_context_features(
        frame, timestamps, ContextSettings(enabled=True, window_seconds=60)
    )
    assert context.loc[0, "ctx_flow_count_60s"] == 6
    assert context.loc[6, "ctx_flow_count_60s"] == 2
    assert context.loc[6, "ctx_unique_dst_ports_60s"] == 2


def test_service_port_ratios_are_available_for_window_model():
    frame, timestamps = _frame()
    context = compute_context_features(
        frame,
        timestamps,
        ContextSettings(enabled=True),
        include_service_ratios=True,
    )
    assert "ctx_port_22_ratio_60s" in context.columns
    assert context.loc[8, "ctx_port_22_ratio_60s"] == 1.0
    assert context.loc[0, "ctx_port_22_ratio_60s"] == 0.0
    assert len(context.columns) == len(CONTEXT_FEATURES) + len(SERVICE_RATIO_FEATURES)


def test_context_disabled_returns_empty_frame():
    frame, timestamps = _frame()
    context = compute_context_features(
        frame, timestamps, ContextSettings(enabled=False)
    )
    assert context.empty
    assert list(context.columns) == []


def test_model_features_include_context_only_when_enabled():
    disabled = ContextSettings(enabled=False)
    enabled = ContextSettings(enabled=True)
    assert model_feature_columns(disabled) == CANONICAL_FEATURES
    assert model_feature_columns(enabled) == CANONICAL_FEATURES + CONTEXT_FEATURES
    assert len(model_feature_columns(enabled)) == 96


def test_context_config_validation(project_config):
    settings = context_settings_from_config(project_config)
    assert settings.enabled is True
    assert settings.window_seconds == 60
    assert settings.group_by == "Src IP"


def test_context_rejects_naive_timestamps():
    frame, timestamps = _frame()
    with pytest.raises(ContextFeatureError, match="timezone-aware"):
        compute_context_features(
            frame,
            timestamps.dt.tz_localize(None),
            ContextSettings(enabled=True),
        )
