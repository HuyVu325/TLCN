from __future__ import annotations

import pandas as pd
import pytest

from src.features import (
    DEFAULT_RUNTIME_TIMEZONE,
    TESTBED_GROUND_TRUTH_TIMEZONE_ENV,
    TimestampError,
    ground_truth_timestamp_settings_from_config,
    parse_timestamps,
    runtime_timestamp_settings_from_config,
)


def test_runtime_timezone_defaults_to_utc(project_config, monkeypatch):
    monkeypatch.delenv("IDS_RUNTIME_TIMEZONE", raising=False)
    settings = runtime_timestamp_settings_from_config(project_config)
    assert settings.source_timezone == DEFAULT_RUNTIME_TIMEZONE == "UTC"

    # Naive CICFlowMeter-like timestamp is interpreted as UTC, not Moncton.
    parsed = parse_timestamps(["2026-12-11 10:19:54"], settings)
    assert parsed.iloc[0] == pd.Timestamp("2026-12-11T10:19:54Z")


def test_runtime_timezone_env_override(project_config, monkeypatch):
    monkeypatch.setenv("IDS_RUNTIME_TIMEZONE", "Asia/Ho_Chi_Minh")
    settings = runtime_timestamp_settings_from_config(project_config)
    assert settings.source_timezone == "Asia/Ho_Chi_Minh"

    parsed = parse_timestamps(["2026-12-11 10:19:54"], settings)
    assert parsed.iloc[0] == pd.Timestamp("2026-12-11T03:19:54Z")


def test_runtime_timezone_invalid_value_raises(project_config, monkeypatch):
    monkeypatch.setenv("IDS_RUNTIME_TIMEZONE", "Not/AZone")
    with pytest.raises(TimestampError, match="IDS_RUNTIME_TIMEZONE"):
        runtime_timestamp_settings_from_config(project_config)


def test_runtime_timezone_does_not_change_config_hash(project_config, monkeypatch):
    before = project_config.hash()
    monkeypatch.setenv("IDS_RUNTIME_TIMEZONE", "UTC")
    runtime_timestamp_settings_from_config(project_config)
    assert project_config.hash() == before


def test_ground_truth_timezone_defaults_to_runtime(project_config, monkeypatch):
    monkeypatch.setenv("IDS_RUNTIME_TIMEZONE", "Asia/Ho_Chi_Minh")
    monkeypatch.delenv(TESTBED_GROUND_TRUTH_TIMEZONE_ENV, raising=False)
    settings = ground_truth_timestamp_settings_from_config(project_config)
    assert settings.source_timezone == "Asia/Ho_Chi_Minh"


def test_ground_truth_timezone_can_be_overridden(project_config, monkeypatch):
    monkeypatch.setenv("IDS_RUNTIME_TIMEZONE", "UTC")
    monkeypatch.setenv(TESTBED_GROUND_TRUTH_TIMEZONE_ENV, "Asia/Ho_Chi_Minh")
    settings = ground_truth_timestamp_settings_from_config(project_config)
    assert settings.source_timezone == "Asia/Ho_Chi_Minh"


def test_ground_truth_timezone_invalid_value_raises(project_config, monkeypatch):
    monkeypatch.setenv(TESTBED_GROUND_TRUTH_TIMEZONE_ENV, "Not/AZone")
    with pytest.raises(TimestampError, match=TESTBED_GROUND_TRUTH_TIMEZONE_ENV):
        ground_truth_timestamp_settings_from_config(project_config)
