from __future__ import annotations

import copy
import json
from pathlib import Path

import pandas as pd
import pytest
import yaml

import src.train as train_module
from src.config import load_config
from src.features import read_flow_csv
from src.manifest import ManifestError, sha256_file
from src.model_io import load_model_bundle
from src.schema import CANONICAL_FEATURES, METADATA_COLUMNS
from src.synthetic import make_synthetic_dataset, synthetic_flows, write_runtime_style_csv
from src.train import TrainError, run_training

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _make_dataset(
    tmp_path: Path,
    *,
    benign_per_day: int = 300,
    attacks_per_day=None,
) -> tuple[Path, Path, Path]:
    data_dir = tmp_path / "data"
    raw = data_dir / "raw"
    day_map = data_dir / "day_map.yaml"
    make_synthetic_dataset(
        raw,
        day_map,
        benign_per_day=benign_per_day,
        attacks_per_day=attacks_per_day,
        seed=101,
    )
    manifest = data_dir / "MANIFEST.sha256"
    lines = [
        f"{sha256_file(path)}  ./{path.name}"
        for path in sorted(raw.glob("*.csv"))
    ]
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return raw, day_map, manifest


def _make_config(
    tmp_path: Path,
    raw: Path,
    day_map: Path,
    manifest: Path,
    *,
    mode: str = "A",
    train_day: str = "monday",
    benign_only: bool = True,
):
    data = copy.deepcopy(
        load_config(PROJECT_ROOT / "config.yaml").as_dict()
    )
    data["paths"] = {
        "raw_dir": str(raw),
        "day_map": str(day_map),
        "manifest": str(manifest),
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
    data["runtime"]["state_file"] = str(tmp_path / "runtime" / "state" / "state.json")
    data["runtime"]["timings_file"] = str(
        tmp_path / "runtime" / "state" / "batch_timings.jsonl"
    )
    data["runtime"]["spool_dir"] = str(tmp_path / "runtime" / "spool")
    data["extractor"]["state_file"] = str(
        tmp_path / "runtime" / "state" / "processed_pcaps.json"
    )
    data["context"]["enabled"] = False
    data["window_model"]["enabled"] = False
    data["model"].update(
        {"n_estimators": 20, "max_samples": 64, "random_state": 42, "n_jobs": 1}
    )
    data["train"].update(
        {"mode": mode, "day": train_day, "benign_only": benign_only}
    )
    data["threshold"]["percentile"] = 99.0
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return load_config(path)


def test_train_end_to_end_and_metadata(tmp_path: Path, monkeypatch):
    raw, day_map, manifest = _make_dataset(tmp_path)
    config = _make_config(tmp_path, raw, day_map, manifest)

    calls: list[str] = []
    original_read = train_module.read_flow_csv

    def spy(path, *args, **kwargs):
        calls.append(Path(path).name)
        return original_read(path, *args, **kwargs)

    monkeypatch.setattr(train_module, "read_flow_csv", spy)

    result = run_training(config)
    assert result.model_path.is_file()
    assert result.metadata_path.is_file()
    # Requirement (f): training must not read Tuesday–Friday.
    assert calls == ["Monday-synthetic.csv"]

    metadata = json.loads(result.metadata_path.read_text(encoding="utf-8"))
    assert metadata["train_mode"] == "A"
    assert [f["file"] for f in metadata["data"]["files"]] == ["Monday-synthetic.csv"]
    assert metadata["feature_columns"] == list(CANONICAL_FEATURES)
    assert metadata["feature_count"] == 76
    assert set(metadata["preprocessing"]["medians"]) == set(CANONICAL_FEATURES)
    assert metadata["percentile"] == 99.0
    assert metadata["threshold"] == pytest.approx(result.bundle.threshold)
    assert metadata["counts"]["benign_rows"] == 300
    assert (
        metadata["counts"]["train_rows_requested"]
        + metadata["counts"]["validation_rows_requested"]
        == 300
    )
    assert metadata["counts"]["excluded_non_benign"] == 0

    # Requirement (g): chronological split with no overlap.
    train_end = pd.Timestamp(metadata["time_split"]["train_end_utc"])
    validation_start = pd.Timestamp(metadata["time_split"]["validation_start_utc"])
    assert train_end < validation_start
    assert metadata["time_split"]["validation_fraction_requested"] == 0.20

    assert "scikit_learn" in metadata["libraries"]
    assert "numpy" in metadata["libraries"]
    assert "pandas" in metadata["libraries"]
    assert metadata["data"]["manifest_sha256"]
    assert metadata["data"]["dataset_hash"]
    assert any("train_mode=A" in warning for warning in metadata["warnings"])

    loaded = load_model_bundle(result.model_path)
    assert loaded.threshold == pytest.approx(metadata["threshold"])
    assert loaded.preprocessor.feature_columns == CANONICAL_FEATURES


def test_extractor_header_matches_metadata_features(tmp_path: Path):
    raw, day_map, manifest = _make_dataset(tmp_path, benign_per_day=120)
    config = _make_config(tmp_path, raw, day_map, manifest)
    result = run_training(config)

    frame = synthetic_flows(5, seed=55, labels={"BENIGN": 5}, day="monday")
    runtime_path = write_runtime_style_csv(frame, tmp_path / "runtime.csv")
    loaded = read_flow_csv(runtime_path, require_metadata=True)
    feature_columns = [c for c in loaded.columns if c not in METADATA_COLUMNS]
    assert feature_columns == result.metadata["feature_columns"]
    assert len(feature_columns) == result.metadata["feature_count"] == 76


def test_train_excludes_non_benign_monday_flows(tmp_path: Path):
    raw, day_map, manifest = _make_dataset(
        tmp_path,
        benign_per_day=120,
        attacks_per_day={"monday": {"DoS Hulk": 12}},
    )
    config = _make_config(tmp_path, raw, day_map, manifest)
    result = run_training(config)
    metadata = result.metadata
    assert metadata["counts"]["benign_rows"] == 120
    assert metadata["counts"]["excluded_non_benign"] == 12
    assert metadata["counts"]["label_counts_monday"]["DoS Hulk"] == 12
    assert any("Excluded 12" in warning for warning in metadata["warnings"])


def test_train_detects_stale_manifest(tmp_path: Path):
    raw, day_map, manifest = _make_dataset(tmp_path, benign_per_day=120)
    config = _make_config(tmp_path, raw, day_map, manifest)
    monday = raw / "Monday-synthetic.csv"
    monday.write_bytes(monday.read_bytes() + b"\n")
    with pytest.raises(ManifestError, match="Hash mismatch"):
        run_training(config)


def test_train_mode_b_requires_prepared_manifest(tmp_path: Path):
    raw, day_map, manifest = _make_dataset(tmp_path, benign_per_day=60)
    config = _make_config(tmp_path, raw, day_map, manifest, mode="B")
    with pytest.raises(TrainError, match="Prepared training manifest"):
        run_training(config)


def test_train_mode_b_loads_prepared_chunks(tmp_path: Path):
    raw, day_map, manifest = _make_dataset(tmp_path, benign_per_day=60)
    config = _make_config(tmp_path, raw, day_map, manifest, mode="B")
    chunk = synthetic_flows(160, seed=71, labels={"BENIGN": 160}, day="monday")
    chunk_path = tmp_path / "processed" / "train_flows" / "chunk.csv"
    write_runtime_style_csv(chunk, chunk_path)
    prepared = {
        "schema_version": 1,
        "mode": "B",
        "files": [
            {
                "file": "processed/train_flows/chunk.csv",
                "sha256": sha256_file(chunk_path),
            }
        ],
    }
    prepared_manifest = tmp_path / "processed" / "train_flows_manifest.json"
    prepared_manifest.parent.mkdir(parents=True, exist_ok=True)
    prepared_manifest.write_text(
        json.dumps(prepared), encoding="utf-8"
    )
    result = run_training(config)
    assert result.metadata["train_mode"] == "B"
    assert result.metadata["counts"]["benign_rows"] == 160
    assert result.metadata["data"]["files"][0]["file"] == "processed/train_flows/chunk.csv"
    assert any("train_mode=B" in warning for warning in result.metadata["warnings"])


def test_train_refuses_non_benign_or_non_monday(tmp_path: Path):
    raw, day_map, manifest = _make_dataset(tmp_path, benign_per_day=60)
    config = _make_config(tmp_path, raw, day_map, manifest, benign_only=False)
    with pytest.raises(TrainError, match="benign_only"):
        run_training(config)

    config = _make_config(tmp_path, raw, day_map, manifest, train_day="tuesday")
    with pytest.raises(TrainError, match="Monday"):
        run_training(config)
