from __future__ import annotations

import copy
import os
from pathlib import Path

import pytest
import yaml

from src.config import (
    Config,
    ConfigError,
    ensure_project_dirs,
    es_client_settings,
    load_config,
    validate_config,
)


def _write_config(tmp_path: Path, data: dict) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _temp_paths(tmp_path: Path) -> dict:
    return {
        "raw_dir": str(tmp_path / "raw"),
        "day_map": str(tmp_path / "day_map.yaml"),
        "manifest": str(tmp_path / "MANIFEST.sha256"),
        "processed_dir": str(tmp_path / "processed"),
        "models_dir": str(tmp_path / "models"),
        "reports_dir": str(tmp_path / "reports"),
        "runtime_flows_dir": str(tmp_path / "runtime" / "flows"),
        "runtime_pcap_dir": str(tmp_path / "runtime" / "pcaps"),
        "train_pcap_dir": str(tmp_path / "train_pcaps"),
        "train_flows_dir": str(tmp_path / "processed" / "train_flows"),
        "train_flows_manifest": str(tmp_path / "processed" / "train_flows_manifest.json"),
        "testbed_raw_dir": str(tmp_path / "testbed" / "raw"),
        "testbed_processed_dir": str(tmp_path / "testbed" / "processed"),
        "testbed_flows": str(tmp_path / "testbed" / "raw" / "flows.csv"),
        "testbed_ground_truth": str(tmp_path / "testbed" / "raw" / "ground_truth.csv"),
        "testbed_split": str(tmp_path / "testbed" / "processed" / "benign_split.json"),
        "testbed_calibrate_flows": str(
            tmp_path / "testbed" / "processed" / "benign_calibrate.csv"
        ),
        "testbed_heldout_flows": str(
            tmp_path / "testbed" / "processed" / "benign_heldout.csv"
        ),
    }


def test_project_config_is_valid(project_config):
    assert project_config.get("dataset.source_timezone") == "America/Moncton"
    assert project_config.get("threshold.percentile") == 99.0
    assert project_config.get("runtime.write_all_scores") is True
    assert project_config.get("train.mode") == "A"
    assert project_config.get("preprocessing.log1p") is False
    assert project_config.get("context.enabled") is True
    assert project_config.get("window_model.enabled") is True
    mapping = project_config.get("dataset.attack_mapping")
    assert len(mapping) == 24
    assert mapping["DoS Hulk"] == "DoS"
    assert mapping["DoS Hulk - Attempted"] == "DoS"
    assert mapping["FTP-Patator - Attempted"] == "FTP-Patator"


def test_config_hash_is_stable(project_config):
    first = project_config.hash()
    second = load_config(project_config.config_path).hash()
    assert first == second
    data = project_config.as_dict()
    data["threshold"]["percentile"] = 95.0
    assert Config(data, project_config.config_path).hash() != first


def test_missing_required_key_raises(project_config, tmp_path):
    data = copy.deepcopy(project_config.as_dict())
    del data["model"]["n_estimators"]
    config = Config(data, tmp_path / "config.yaml")
    with pytest.raises(ConfigError, match="model.n_estimators"):
        validate_config(config)


@pytest.mark.parametrize(
    "key,value",
    [
        ("dataset.source_timezone", "Not/AZone"),
        ("threshold.percentile", 100.0),
        ("threshold.percentile", 0.0),
        ("split.validation_fraction", 1.0),
        ("train.mode", "C"),
        ("preprocessing.nan_policy", "magic"),
        ("train.day", "saturday"),
    ],
)
def test_invalid_values_rejected(project_config, tmp_path, key, value):
    data = copy.deepcopy(project_config.as_dict())
    node = data
    parts = key.split(".")
    for part in parts[:-1]:
        node = node[part]
    node[parts[-1]] = value
    config = Config(data, tmp_path / "config.yaml")
    with pytest.raises(ConfigError):
        validate_config(config)


def test_output_inside_raw_is_rejected(project_config, tmp_path):
    data = copy.deepcopy(project_config.as_dict())
    data["paths"]["raw_dir"] = str(tmp_path / "raw")
    data["paths"]["processed_dir"] = str(tmp_path / "raw" / "processed")
    config = Config(data, tmp_path / "config.yaml")
    with pytest.raises(ConfigError, match="inside paths.raw_dir"):
        validate_config(config)


def test_unknown_column_alias_target_rejected(project_config, tmp_path):
    data = copy.deepcopy(project_config.as_dict())
    data["dataset"]["column_aliases"] = {"Weird": "NotAFeature"}
    config = Config(data, tmp_path / "config.yaml")
    with pytest.raises(ConfigError, match="not a canonical column"):
        validate_config(config)


def test_ignored_canonical_column_rejected(project_config, tmp_path):
    data = copy.deepcopy(project_config.as_dict())
    data["dataset"]["ignored_columns"] = ["Label"]
    config = Config(data, tmp_path / "config.yaml")
    with pytest.raises(ConfigError, match="canonical column"):
        validate_config(config)


def test_paths_resolve_relative_to_config(project_config, tmp_path):
    data = copy.deepcopy(project_config.as_dict())
    data["paths"] = {
        "raw_dir": "data/raw",
        "day_map": "data/day_map.yaml",
        "manifest": "data/MANIFEST.sha256",
        "processed_dir": "work/processed",
        "models_dir": "work/models",
        "reports_dir": "work/reports",
        "runtime_flows_dir": "work/runtime/flows",
        "runtime_pcap_dir": "work/runtime/pcaps",
        "train_pcap_dir": "data/train_pcaps",
        "train_flows_dir": "work/processed/train_flows",
        "train_flows_manifest": "work/processed/train_flows_manifest.json",
        "testbed_raw_dir": "data/testbed/raw",
        "testbed_processed_dir": "work/testbed",
        "testbed_flows": "data/testbed/raw/flows.csv",
        "testbed_ground_truth": "data/testbed/raw/ground_truth.csv",
        "testbed_split": "work/testbed/benign_split.json",
        "testbed_calibrate_flows": "work/testbed/benign_calibrate.csv",
        "testbed_heldout_flows": "work/testbed/benign_heldout.csv",
    }
    config = load_config(_write_config(tmp_path, data))
    assert config.root == tmp_path.resolve()
    assert config.resolve_path("paths.raw_dir") == (tmp_path / "data/raw").resolve()
    assert config.resolve_path("paths.processed_dir") == (
        tmp_path / "work/processed"
    ).resolve()


def test_ensure_project_dirs(project_config, tmp_path):
    data = copy.deepcopy(project_config.as_dict())
    data["paths"] = _temp_paths(tmp_path)
    data["runtime"]["state_file"] = str(tmp_path / "runtime" / "state" / "state.json")
    data["runtime"]["spool_dir"] = str(tmp_path / "runtime" / "spool")
    config = load_config(_write_config(tmp_path, data))
    created = ensure_project_dirs(config)
    for key in (
        "paths.processed_dir",
        "paths.models_dir",
        "paths.reports_dir",
        "paths.runtime_flows_dir",
        "paths.testbed_processed_dir",
        "runtime.spool_dir",
    ):
        assert created[key].is_dir(), key
    assert created["runtime.state_file"].parent.is_dir()


def test_es_client_settings_env_override(project_config, monkeypatch):
    monkeypatch.setenv("ELASTICSEARCH_HOSTS", "http://es.example:9200,http://es2:9200")
    monkeypatch.setenv("ELASTICSEARCH_USERNAME", "user")
    monkeypatch.setenv("ELASTICSEARCH_PASSWORD", "secret")
    settings = es_client_settings(project_config)
    assert settings["hosts"] == ["http://es.example:9200", "http://es2:9200"]
    assert settings["basic_auth"] == ("user", "secret")
