from __future__ import annotations

import copy
from pathlib import Path

import yaml

from src.config import load_config
from src.manifest import sha256_file
from src.synthetic import make_synthetic_dataset

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def write_dataset_manifest(raw: Path) -> Path:
    manifest = raw.parent / "MANIFEST.sha256"
    lines = [
        f"{sha256_file(path)}  ./{path.name}"
        for path in sorted(raw.glob("*.csv"))
    ]
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest


def make_project(
    tmp_path: Path,
    *,
    benign_per_day: int = 120,
    attacks_per_day=None,
    mode: str = "A",
    write_all_scores: bool = True,
    extractor_command=None,
    extractor_version=None,
    context_enabled: bool = False,
    window_enabled: bool = False,
):
    data_dir = tmp_path / "data"
    raw = data_dir / "raw"
    day_map = data_dir / "day_map.yaml"
    make_synthetic_dataset(
        raw,
        day_map,
        benign_per_day=benign_per_day,
        attacks_per_day=attacks_per_day,
        seed=321,
    )
    manifest = write_dataset_manifest(raw)
    config = make_config(
        tmp_path,
        raw,
        day_map,
        manifest,
        mode=mode,
        write_all_scores=write_all_scores,
        extractor_command=extractor_command,
        extractor_version=extractor_version,
        context_enabled=context_enabled,
        window_enabled=window_enabled,
    )
    return config, raw, day_map, manifest


def make_config(
    tmp_path: Path,
    raw: Path,
    day_map: Path,
    manifest: Path,
    *,
    mode: str = "A",
    write_all_scores: bool = True,
    extractor_command=None,
    extractor_version=None,
    context_enabled: bool = False,
    window_enabled: bool = False,
):
    data = copy.deepcopy(load_config(PROJECT_ROOT / "config.yaml").as_dict())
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
    data["context"]["enabled"] = context_enabled
    data["window_model"]["enabled"] = window_enabled
    data["window_model"].update(
        {"n_estimators": 20, "max_samples": 64, "random_state": 42, "n_jobs": 1}
    )
    data["model"].update(
        {"n_estimators": 20, "max_samples": 64, "random_state": 42, "n_jobs": 1}
    )
    data["train"]["mode"] = mode
    data["runtime"].update(
        {
            "write_all_scores": write_all_scores,
            "state_file": str(tmp_path / "runtime" / "state" / "processed_csv.json"),
            "timings_file": str(tmp_path / "runtime" / "state" / "batch_timings.jsonl"),
            "spool_dir": str(tmp_path / "runtime" / "spool"),
            "stable_file_seconds": 2,
        }
    )
    data["extractor"]["state_file"] = str(
        tmp_path / "runtime" / "state" / "processed_pcaps.json"
    )
    data["extractor"]["command"] = extractor_command
    data["extractor"]["version"] = extractor_version
    data["evaluation"]["p_percentiles"] = [90.0, 95.0, 99.0]
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return load_config(path)


def write_manifest_from_files(manifest_path: Path, files: list[Path], *, root: Path) -> None:
    entries = []
    for path in files:
        try:
            relative = path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            relative = str(path)
        entries.append({"file": relative, "sha256": sha256_file(path)})
    import json

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps({"schema_version": 1, "files": entries}, indent=2),
        encoding="utf-8",
    )
