#!/usr/bin/env python
"""Prepare training flows for ``train.mode A`` or ``B``.

Mode A (default) uses the relabelled Monday CSV directly; this command only
verifies the day map + manifest.  Mode B follows the runtime-like pipeline:

    pcapfix (optional) -> reordercap (optional) -> editcap -i 60
    -> CICFlowMeter (runtime build) -> one CSV per 60 s chunk

The resulting CSVs and their hashes are written under
``paths.train_flows_dir`` and listed in ``paths.train_flows_manifest``.
``train.py --mode B`` reads exactly that manifest.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import logging
import subprocess
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.config import Config, ConfigError, ensure_project_dirs, load_config
from src.daymap import DayMapError, load_day_map
from src.flow_extractor import (
    ExtractorError,
    _preprocess_pcap,
    extract_pcap,
)
from src.logging_utils import setup_logging
from src.manifest import ManifestError, load_manifest, sha256_file
from src.reporting import utc_now_iso, write_json_atomic

logger = logging.getLogger("prepare_training")


class PrepareError(ValueError):
    """Training flow preparation cannot proceed."""


def _relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return str(path)


def _run_editcap(
    pcap: Path, work_dir: Path, config: Config
) -> list[Path]:
    editcap = str(config.get("extractor.editcap_path"))
    interval = str(int(config.get("extractor.editcap_interval_seconds")))
    prefix = work_dir / "chunk"
    command = [editcap, "-i", interval, str(pcap), str(prefix)]
    logger.info("Splitting pcap with editcap", extra={"argv": command})
    try:
        completed = subprocess.run(
            command,
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            timeout=float(config.get("extractor.timeout_seconds")),
            check=False,
        )
    except FileNotFoundError as exc:
        raise PrepareError(f"editcap executable not found: {editcap}") from exc
    except subprocess.TimeoutExpired as exc:
        raise PrepareError("editcap timed out") from exc
    if completed.returncode != 0:
        raise PrepareError(
            f"editcap failed ({completed.returncode}): "
            f"{(completed.stderr or completed.stdout or '')[-2000:]}"
        )
    chunks = sorted(
        path
        for path in work_dir.glob("chunk*")
        if path.is_file()
        and path.suffix.casefold() in {".pcap", ".pcapng", ".cap"}
    )
    if not chunks:
        raise PrepareError(f"editcap produced no chunk files in {work_dir}")
    return chunks


def prepare_mode_a(config: Config) -> dict[str, Any]:
    day_map = load_day_map(
        config.resolve_path("paths.day_map"),
        config.resolve_path("paths.raw_dir"),
        require_exists=True,
    )
    files = day_map.files_for("monday")
    if not files:
        raise PrepareError("day_map has no Monday files for mode A")
    manifest = load_manifest(config.resolve_path("paths.manifest"))
    hashes = [manifest.verify(path, day_map.raw_dir) for path in files]
    logger.info(
        "Mode A verified: relabelled Monday CSV will be used directly",
        extra={"files": [day_map.relative_path(path) for path in files]},
    )
    result = {
        "mode": "A",
        "created_at_utc": utc_now_iso(),
        "files": [
            {"file": day_map.relative_path(path), "sha256": digest}
            for path, digest in zip(files, hashes, strict=True)
        ],
        "note": "train.mode=A reads day_map directly; no flows were rewritten.",
    }
    report = config.resolve_path("paths.processed_dir") / "prepare_mode_A.json"
    write_json_atomic(report, result)
    return result


def prepare_mode_b(config: Config, *, pcap_arg: str | None = None) -> dict[str, Any]:
    if not config.get("extractor.command"):
        raise PrepareError(
            "train.mode=B needs extractor.command (the Engelen et al. build). "
            "Set it in config.yaml; this project will not guess its CLI."
        )
    ensure_project_dirs(config)
    pcap_dir = Path(pcap_arg).expanduser().resolve() if pcap_arg else config.resolve_path(
        "paths.train_pcap_dir"
    )
    if pcap_dir.is_file():
        pcaps = [pcap_dir]
    elif pcap_dir.is_dir():
        pcaps = sorted(
            path
            for path in pcap_dir.iterdir()
            if path.is_file() and path.suffix.casefold() in {".pcap", ".pcapng", ".cap"}
        )
    else:
        raise PrepareError(f"Monday pcap path not found: {pcap_dir}")
    if not pcaps:
        raise PrepareError(f"No pcap files found in {pcap_dir}")

    output_dir = config.resolve_path("paths.train_flows_dir")
    output_dir.mkdir(parents=True, exist_ok=True)
    work_root = config.resolve_path("paths.processed_dir") / "prepare_work"
    work_root.mkdir(parents=True, exist_ok=True)
    child_data = copy.deepcopy(config.as_dict())
    child_data["extractor"]["use_pcapfix"] = False
    child_data["extractor"]["use_reordercap"] = False
    child = Config(child_data, config.config_path)

    all_outputs: list[dict[str, Any]] = []
    source_info: list[dict[str, Any]] = []
    for pcap in pcaps:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        work_dir = work_root / f"{pcap.stem}_{stamp}"
        work_dir.mkdir(parents=True, exist_ok=False)
        cleaned, preprocess_timings = _preprocess_pcap(pcap, work_dir, config)
        chunks = _run_editcap(cleaned, work_dir, config)
        logger.info(
            "pcap split into runtime-like chunks",
            extra={"pcap": pcap.name, "chunks": len(chunks)},
        )
        for chunk in chunks:
            result = extract_pcap(
                chunk,
                child,
                output_flows_dir=output_dir,
                work_root=work_dir / "cfm",
            )
            for item in result["output_csvs"]:
                path = Path(item["path"])
                all_outputs.append(
                    {
                        "file": _relative(path, config.root),
                        "sha256": sha256_file(path),
                        "rows_unknown": True,
                        "source_pcap": pcap.name,
                    }
                )
        source_info.append(
            {
                "pcap": pcap.name,
                "path": _relative(pcap, config.root),
                "sha256": sha256_file(pcap),
                "size_bytes": int(pcap.stat().st_size),
                "chunks": len(chunks),
                "preprocess_timings": preprocess_timings,
            }
        )

    if not all_outputs:
        raise PrepareError("CICFlowMeter produced no training CSVs")
    manifest = {
        "schema_version": 1,
        "mode": "B",
        "created_at_utc": utc_now_iso(),
        "config_hash": config.hash(),
        "source_pcaps": source_info,
        "files": all_outputs,
    }
    manifest_path = config.resolve_path("paths.train_flows_manifest")
    write_json_atomic(manifest_path, manifest)
    logger.info(
        "Mode B training flows prepared",
        extra={"files": len(all_outputs), "manifest": str(manifest_path)},
    )
    return manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--mode", choices=("A", "B"), default=None)
    parser.add_argument("--pcap", default=None, help="Monday pcap file or directory")
    parser.add_argument("--log-level", default="INFO")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.log_level)
    try:
        config = load_config(args.config)
        mode = (args.mode or str(config.get("train.mode"))).upper()
        if mode == "A":
            result = prepare_mode_a(config)
            print(f"Mode A ready: {len(result['files'])} Monday CSV file(s) verified")
        else:
            result = prepare_mode_b(config, pcap_arg=args.pcap)
            print(
                f"Mode B ready: {len(result['files'])} chunk CSV(s) from "
                f"{len(result['source_pcaps'])} pcap(s)"
            )
    except (
        ConfigError,
        DayMapError,
        ManifestError,
        ExtractorError,
        PrepareError,
        OSError,
    ) as exc:
        logger.error("prepare_training_flows failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
