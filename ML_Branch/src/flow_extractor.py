#!/usr/bin/env python
"""pcap -> CICFlowMeter CSV wrapper.

The Engelen et al. (WTMC 2021) CICFlowMeter build is not installed in this
environment, so the CLI is a **command template** in ``config.yaml``:

    extractor.command: >
      "<extractor>" --input "{pcap}" --output "{output_dir}"

Placeholders: ``{extractor}``, ``{pcap}``, ``{input_dir}``, ``{output_dir}``,
``{work_dir}``.  Quotes are shell-style; paths are substituted as one argv item,
so spaces are safe when the placeholder is quoted.

Runtime guarantees:
* the newest pcap in the rotation directory is considered still being written
  and is skipped (``--include-newest`` overrides for manual runs);
* a file modified less than ``extractor.min_stable_seconds`` ago is skipped;
* every pcap is recorded in ``extractor.state_file`` and processed once;
* an extractor error is logged/recorded and the loop continues;
* only CSV files are moved into ``paths.runtime_flows_dir`` (watch dir for
  ``detect.py``), never raw pcaps.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import os
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.config import Config, ConfigError, ensure_project_dirs, load_config
from src.logging_utils import setup_logging
from src.reporting import utc_now_iso

logger = logging.getLogger("flow_extractor")

PCAP_SUFFIXES = {".pcap", ".pcapng", ".cap"}


class ExtractorError(ValueError):
    """Extraction cannot proceed (configuration, tool or output failure)."""


@dataclass(frozen=True)
class RenderedCommand:
    argv: list[str]
    label: str


def _iso(value: Any) -> str:
    timestamp = dt.datetime.fromtimestamp(value, dt.timezone.utc)
    return timestamp.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def render_command(template: str | None, mapping: dict[str, Any], label: str) -> RenderedCommand:
    if not template or not str(template).strip():
        raise ExtractorError(
            f"{label} command is not configured. Set it in config.yaml after "
            f"reading the extractor's README; do not guess its CLI."
        )
    if "{extractor}" in str(template) and not mapping.get("extractor"):
        raise ExtractorError(
            "extractor.command uses {extractor} but extractor.path is null; set "
            "the path or inline the executable in the command template"
        )
    try:
        tokens = shlex.split(str(template), posix=True)
    except ValueError as exc:
        raise ExtractorError(f"Cannot parse {label} command: {exc}") from exc
    argv: list[str] = []
    for token in tokens:
        try:
            rendered = token.format_map(mapping)
        except KeyError as exc:
            raise ExtractorError(
                f"Unknown placeholder {exc.args[0]!r} in {label} command"
            ) from exc
        if rendered:
            argv.append(rendered)
    if not argv:
        raise ExtractorError(f"{label} command is empty")
    return RenderedCommand(argv=argv, label=label)


def _run_command(
    command: RenderedCommand, *, cwd: Path, timeout: float
) -> subprocess.CompletedProcess[str]:
    logger.info(
        "Running external command",
        extra={"command": command.label, "argv": command.argv, "cwd": str(cwd)},
    )
    try:
        completed = subprocess.run(
            command.argv,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ExtractorError(
            f"{command.label} executable not found: {command.argv[0]}"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise ExtractorError(
            f"{command.label} timed out after {timeout:g}s"
        ) from exc
    if completed.returncode != 0:
        stderr = (completed.stderr or "")[-2000:]
        stdout = (completed.stdout or "")[-1000:]
        raise ExtractorError(
            f"{command.label} failed with exit code {completed.returncode}; "
            f"stdout={stdout!r} stderr={stderr!r}"
        )
    return completed


def _preprocess_pcap(
    pcap: Path, work_dir: Path, config: Config
) -> tuple[Path, dict[str, float]]:
    current = pcap
    timings: dict[str, float] = {}
    timeout = float(config.get("extractor.timeout_seconds"))
    if bool(config.get("extractor.use_pcapfix")):
        output = work_dir / "pcapfix.pcap"
        command = render_command(
            config.get("extractor.pcapfix_command"),
            {
                "input": current.as_posix(),
                "output": output.as_posix(),
                "work_dir": work_dir.as_posix(),
            },
            "pcapfix",
        )
        started = time.perf_counter()
        _run_command(command, cwd=work_dir, timeout=timeout)
        timings["pcapfix_ms"] = (time.perf_counter() - started) * 1000.0
        if not output.is_file():
            raise ExtractorError(f"pcapfix did not produce {output}")
        current = output
    if bool(config.get("extractor.use_reordercap")):
        output = work_dir / "reordered.pcap"
        command = render_command(
            config.get("extractor.reordercap_command"),
            {
                "input": current.as_posix(),
                "output": output.as_posix(),
                "work_dir": work_dir.as_posix(),
            },
            "reordercap",
        )
        started = time.perf_counter()
        _run_command(command, cwd=work_dir, timeout=timeout)
        timings["reordercap_ms"] = (time.perf_counter() - started) * 1000.0
        if not output.is_file():
            raise ExtractorError(f"reordercap did not produce {output}")
        current = output
    return current, timings


def extract_pcap(
    pcap: Path,
    config: Config,
    *,
    output_flows_dir: Path,
    work_root: Path,
) -> dict[str, Any]:
    """Run the extractor for one closed pcap and move resulting CSVs."""
    if not config.get("extractor.command"):
        raise ExtractorError(
            "extractor.command is null. Install the Engelen et al. CICFlowMeter "
            "build, read its README, and set the command template in config.yaml."
        )
    pcap_closed_at = pcap.stat().st_mtime
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    work_dir = work_root / f"{pcap.stem}_{stamp}_{os.getpid()}"
    output_dir = work_dir / "out"
    output_dir.mkdir(parents=True, exist_ok=False)

    preprocess_timings: dict[str, float] = {}
    processed_pcap, preprocess_timings = _preprocess_pcap(pcap, work_dir, config)
    extractor_path = config.get("extractor.path")
    command = render_command(
        config.get("extractor.command"),
        {
            "extractor": str(extractor_path) if extractor_path else "",
            "pcap": processed_pcap.as_posix(),
            "input_dir": pcap.parent.as_posix(),
            "output_dir": output_dir.as_posix(),
            "work_dir": work_dir.as_posix(),
        },
        "CICFlowMeter",
    )
    cfm_started_at = dt.datetime.now(dt.timezone.utc)
    started = time.perf_counter()
    _run_command(
        command,
        cwd=work_dir,
        timeout=float(config.get("extractor.timeout_seconds")),
    )
    cfm_ms = (time.perf_counter() - started) * 1000.0
    cfm_finished_at = dt.datetime.now(dt.timezone.utc)

    pattern = str(config.get("extractor.output_glob"))
    found = sorted(
        path
        for path in output_dir.rglob(pattern)
        if path.is_file() and path.suffix.casefold() == ".csv"
    )
    if not found:
        raise ExtractorError(
            f"CICFlowMeter produced no CSV matching {pattern!r} in {output_dir}"
        )

    output_flows_dir.mkdir(parents=True, exist_ok=True)
    moved: list[dict[str, Any]] = []
    for source in found:
        destination = output_flows_dir / f"{pcap.stem}__{stamp}__{source.name}"
        suffix = 1
        while destination.exists():
            destination = output_flows_dir / (
                f"{pcap.stem}__{stamp}__{suffix}__{source.name}"
            )
            suffix += 1
        shutil.move(str(source), str(destination))
        moved.append(
            {
                "file": destination.name,
                "path": str(destination),
                "size_bytes": int(destination.stat().st_size),
            }
        )
    grace_ms = max(0.0, (cfm_started_at.timestamp() - pcap_closed_at) * 1000.0)
    result = {
        "pcap": pcap.name,
        "path": str(pcap),
        "status": "success",
        "processed_at_utc": utc_now_iso(),
        "pcap_closed_at": _iso(pcap_closed_at),
        "cfm_started_at": cfm_started_at.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "cfm_finished_at": cfm_finished_at.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "cfm_ms": round(cfm_ms, 3),
        "grace_ms": round(grace_ms, 3),
        "preprocess_timings": preprocess_timings,
        "extractor_version": config.get("extractor.version"),
        "output_csvs": moved,
        "size_bytes": int(pcap.stat().st_size),
        "mtime_ns": int(pcap.stat().st_mtime_ns),
        "work_dir": str(work_dir),
    }
    logger.info(
        "pcap extracted",
        extra={
            "pcap": pcap.name,
            "output_csvs": [item["file"] for item in moved],
            "cfm_ms": result["cfm_ms"],
            "grace_ms": result["grace_ms"],
        },
    )
    return result


def load_state(config: Config) -> dict[str, Any]:
    path = config.resolve_path("extractor.state_file")
    if not path.exists():
        return {"version": 1, "files": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.error("Cannot read extractor state %s: %s", path, exc)
        return {"version": 1, "files": {}}
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        return {"version": 1, "files": {}}
    return data


def save_state(config: Config, state: dict[str, Any]) -> Path:
    path = config.resolve_path("extractor.state_file")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(state, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink(missing_ok=True)
    return path


def _pcap_files(pcap_dir: Path) -> list[Path]:
    if not pcap_dir.is_dir():
        raise ExtractorError(f"pcap directory not found: {pcap_dir}")
    files = [
        path
        for path in pcap_dir.iterdir()
        if path.is_file() and path.suffix.casefold() in PCAP_SUFFIXES
    ]
    return sorted(files, key=lambda path: path.stat().st_mtime)


def extract_once(
    config: Config,
    *,
    include_newest: bool = False,
    retry_failed: bool = False,
    max_files: int | None = None,
) -> list[dict[str, Any]]:
    if not config.get("extractor.command"):
        raise ExtractorError(
            "extractor.command is null. Install the Engelen et al. CICFlowMeter "
            "build, read its README, and set the command template in config.yaml."
        )
    ensure_project_dirs(config)
    pcap_dir = config.resolve_path("paths.runtime_pcap_dir")
    output_flows_dir = config.resolve_path("paths.runtime_flows_dir")
    work_root = output_flows_dir.parent / "extractor_work"
    work_root.mkdir(parents=True, exist_ok=True)

    files = _pcap_files(pcap_dir)
    if not include_newest and files:
        skipped = files[-1]
        logger.info(
            "Skipping newest pcap (assumed still being written)",
            extra={"pcap": skipped.name},
        )
        files = files[:-1]

    state = load_state(config)
    now = time.time()
    stable = float(config.get("extractor.min_stable_seconds"))
    candidates: list[Path] = []
    for path in files:
        entry = state["files"].get(path.name)
        if entry is not None:
            if not (retry_failed and entry.get("status") != "success"):
                continue
            logger.info("Retrying previously failed pcap", extra={"pcap": path.name})
            state["files"].pop(path.name, None)
        try:
            age = now - path.stat().st_mtime
        except OSError:
            continue
        if age < stable:
            logger.info(
                "Skipping pcap modified too recently",
                extra={"pcap": path.name, "age_s": round(age, 3)},
            )
            continue
        candidates.append(path)
    if max_files is not None:
        candidates = candidates[:max_files]

    results: list[dict[str, Any]] = []
    for pcap in candidates:
        try:
            result = extract_pcap(
                pcap,
                config,
                output_flows_dir=output_flows_dir,
                work_root=work_root,
            )
        except Exception as exc:  # one bad pcap must not stop the loop
            logger.exception("pcap extraction failed: %s", pcap)
            stat = pcap.stat()
            result = {
                "pcap": pcap.name,
                "path": str(pcap),
                "status": "failed",
                "processed_at_utc": utc_now_iso(),
                "error": f"{type(exc).__name__}: {exc}",
                "size_bytes": int(stat.st_size),
                "mtime_ns": int(stat.st_mtime_ns),
            }
        state["files"][pcap.name] = result
        save_state(config, state)
        results.append(result)
    return results


def run_extractor(
    config: Config,
    *,
    once: bool = True,
    include_newest: bool = False,
    retry_failed: bool = False,
    max_files: int | None = None,
) -> list[dict[str, Any]]:
    if once:
        return extract_once(
            config,
            include_newest=include_newest,
            retry_failed=retry_failed,
            max_files=max_files,
        )
    interval = float(config.get("runtime.poll_interval_seconds"))
    results: list[dict[str, Any]] = []
    logger.info("Starting extractor watch loop", extra={"poll_interval_s": interval})
    try:
        while True:
            results.extend(
                extract_once(
                    config,
                    include_newest=include_newest,
                    retry_failed=retry_failed,
                    max_files=max_files,
                )
            )
            time.sleep(interval)
    except KeyboardInterrupt:
        logger.info("Extractor watch loop stopped")
    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--once", action="store_true", help="Process eligible pcaps and exit")
    parser.add_argument("--include-newest", action="store_true")
    parser.add_argument("--retry-failed", action="store_true")
    parser.add_argument("--max-files", type=int, default=None)
    parser.add_argument("--log-level", default="INFO")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.log_level)
    try:
        config = load_config(args.config)
        results = run_extractor(
            config,
            once=args.once,
            include_newest=args.include_newest,
            retry_failed=args.retry_failed,
            max_files=args.max_files,
        )
    except (ConfigError, ExtractorError, OSError) as exc:
        logger.error("Flow extraction failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"Processed {len(results)} pcap(s)")
    for result in results:
        print(
            f"  {result['pcap']}: {result['status']} "
            f"cfm_ms={result.get('cfm_ms')} "
            + (
                f"csvs={len(result.get('output_csvs', []))}"
                if result["status"] == "success"
                else f"error={result.get('error')}"
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
