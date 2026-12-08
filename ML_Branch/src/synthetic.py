"""Synthetic CICFlowMeter-like data for tests and dry runs.

This module is **not** used by the production pipeline.  It generates
deterministic flow tables with the real CICIDS2017 column names (including
CICFlowMeter quirks such as leading spaces and ``Fwd Header Length.1``) so the
full pipeline can be exercised before the real dataset is available.

Timestamps are stamped on the actual CICIDS2017 weekdays (Mon 2017-07-03 ..
Fri 2017-07-07) in the configured source timezone (naive local strings).
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any, Mapping, Sequence

import numpy as np
import pandas as pd
import yaml

from src.config import WEEKDAYS
from src.schema import CANONICAL_FEATURES, LABEL_COLUMN, METADATA_COLUMNS

DAY_DATES: dict[str, dt.date] = {
    "monday": dt.date(2017, 7, 3),
    "tuesday": dt.date(2017, 7, 4),
    "wednesday": dt.date(2017, 7, 5),
    "thursday": dt.date(2017, 7, 6),
    "friday": dt.date(2017, 7, 7),
}

SYNTHETIC_ATTACKS: dict[str, dict[str, int]] = {
    "tuesday": {"FTP-Patator": 25, "SSH-Patator": 20},
    "wednesday": {
        "DoS Hulk": 30,
        "DoS GoldenEye": 15,
        "DoS Slowloris": 10,
        "DoS Slowhttptest": 10,
    },
    "thursday": {
        "Web Attack - Brute Force": 15,
        "Web Attack - XSS": 10,
        "Infiltration": 5,
    },
    "friday": {"Bot": 10, "PortScan": 25, "DDoS": 20},
}

_RAW_METADATA_NAMES = {
    "Flow ID": "Flow ID",
    "Src IP": "Source IP",
    "Dst IP": "Destination IP",
    "Src Port": "Source Port",
    "Dst Port": "Destination Port",
    "Protocol": "Protocol",
    "Timestamp": "Timestamp",
}


def _expand_labels(
    labels: Mapping[str, int] | Sequence[str] | None, n_rows: int
) -> list[str]:
    if labels is None:
        return ["BENIGN"] * n_rows
    if isinstance(labels, Mapping):
        expanded: list[str] = []
        for label, count in labels.items():
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise ValueError(f"Synthetic label count for {label!r} must be >= 0")
            expanded.extend([str(label)] * count)
        if len(expanded) != n_rows:
            raise ValueError(
                f"Label counts sum to {len(expanded)}, expected {n_rows}"
            )
        return expanded
    sequence = [str(label) for label in labels]
    if len(sequence) != n_rows:
        raise ValueError(f"labels has {len(sequence)} entries, expected {n_rows}")
    return sequence


def _safe_divide(numerator: np.ndarray, denominator: np.ndarray) -> np.ndarray:
    denominator = np.where(denominator <= 0, 1.0, denominator)
    return numerator / denominator


def synthetic_flows(
    n_rows: int,
    *,
    seed: int = 0,
    labels: Mapping[str, int] | Sequence[str] | None = None,
    day: str = "monday",
    start_hour: int = 9,
) -> pd.DataFrame:
    """Generate ``n_rows`` deterministic flows with all canonical columns."""
    if isinstance(n_rows, bool) or not isinstance(n_rows, int) or n_rows < 1:
        raise ValueError("n_rows must be a positive integer")
    day_key = str(day).strip().casefold()
    if day_key not in DAY_DATES:
        raise ValueError(f"Unknown day {day!r}; expected one of {', '.join(WEEKDAYS)}")

    label_values = _expand_labels(labels, n_rows)
    labels_array = np.array(label_values, dtype=object)
    rng = np.random.default_rng(seed)

    # -- metadata ---------------------------------------------------------
    src_ips = np.array(
        [f"192.168.10.{rng.integers(1, 40)}" for _ in range(n_rows)], dtype=object
    )
    dst_ips = np.array(
        [f"10.0.0.{rng.integers(1, 60)}" for _ in range(n_rows)], dtype=object
    )
    src_ports = rng.integers(1024, 65536, n_rows)
    common_dst_ports = np.array([80, 443, 22, 21, 53, 8080, 3306])
    dst_ports = rng.choice(common_dst_ports, size=n_rows).astype(int)
    protocols = np.where(np.isin(dst_ports, [53]), "UDP", "TCP").astype(object)

    base_date = DAY_DATES[day_key]
    start = dt.datetime.combine(base_date, dt.time(hour=start_hour))
    offsets = np.sort(rng.integers(0, 8 * 3600, size=n_rows))
    timestamps = (
        pd.Series(pd.Timestamp(start) + pd.to_timedelta(offsets, unit="s"))
        .dt.strftime("%d/%m/%Y %H:%M:%S")
        .to_numpy(dtype=object)
    )

    # -- raw quantities that drive derived statistics ---------------------
    duration = rng.integers(1_000, 120_000_000, n_rows).astype("float64")
    fwd_pkts = rng.integers(1, 50, n_rows).astype("float64")
    bwd_pkts = rng.integers(0, 50, n_rows).astype("float64")
    fwd_bytes = fwd_pkts * rng.integers(40, 1200, n_rows)
    bwd_bytes = bwd_pkts * rng.integers(40, 1200, n_rows)

    fin = (rng.random(n_rows) < 0.08).astype(float)
    syn = (rng.random(n_rows) < 0.25).astype(float)
    rst = (rng.random(n_rows) < 0.05).astype(float)
    psh = (rng.random(n_rows) < 0.35).astype(float)
    ack = (rng.random(n_rows) < 0.75).astype(float)
    urg = (rng.random(n_rows) < 0.02).astype(float)
    cwr = (rng.random(n_rows) < 0.02).astype(float)
    ece = (rng.random(n_rows) < 0.01).astype(float)

    idle_scale = np.ones(n_rows)

    # -- attack-like shifts (for meaningful dry-run metrics) --------------
    for label in sorted(set(label_values)):
        key = label.casefold()
        if key == "benign":
            continue
        idx = np.where(np.char.lower(labels_array.astype(str)) == key)[0]
        if idx.size == 0:
            continue
        if "dos" in key or "ddos" in key:
            duration[idx] = rng.integers(500, 20_000, idx.size)
            fwd_pkts[idx] = rng.integers(80, 800, idx.size)
            bwd_pkts[idx] = rng.integers(0, 20, idx.size)
            syn[idx] = 1.0
            psh[idx] = 1.0
        elif "portscan" in key:
            duration[idx] = rng.integers(200, 5_000, idx.size)
            fwd_pkts[idx] = rng.integers(1, 4, idx.size)
            bwd_pkts[idx] = 0.0
            syn[idx] = 1.0
            rst[idx] = 1.0
            dst_ports[idx] = rng.integers(1, 65536, idx.size)
        elif "patator" in key:
            duration[idx] = rng.integers(50_000, 2_000_000, idx.size)
            fwd_pkts[idx] = rng.integers(20, 120, idx.size)
            bwd_pkts[idx] = rng.integers(1, 5, idx.size)
            psh[idx] = 1.0
            ack[idx] = 1.0
        elif "bot" in key:
            idle_scale[idx] = 20.0

    fwd_bytes = fwd_pkts * rng.integers(40, 1200, n_rows)
    bwd_bytes = bwd_pkts * rng.integers(40, 1200, n_rows)
    total_pkts = fwd_pkts + bwd_pkts
    total_bytes = fwd_bytes + bwd_bytes
    seconds = duration / 1e6

    fwd_pkt_mean = _safe_divide(fwd_bytes, fwd_pkts)
    bwd_pkt_mean = _safe_divide(bwd_bytes, bwd_pkts)
    fwd_pkt_max = fwd_pkt_mean * rng.uniform(1.2, 3.0, n_rows)
    bwd_pkt_max = np.where(bwd_pkts > 0, bwd_pkt_mean * rng.uniform(1.2, 3.0, n_rows), 0.0)
    fwd_pkt_min = np.where(fwd_pkts > 0, fwd_pkt_mean * rng.uniform(0.2, 0.9, n_rows), 0.0)
    bwd_pkt_min = np.where(bwd_pkts > 0, bwd_pkt_mean * rng.uniform(0.2, 0.9, n_rows), 0.0)
    fwd_pkt_std = fwd_pkt_mean * rng.uniform(0.05, 0.5, n_rows)
    bwd_pkt_std = bwd_pkt_mean * rng.uniform(0.05, 0.5, n_rows)

    flow_iat_mean = duration / np.maximum(total_pkts - 1, 1)
    fwd_iat_mean = duration / np.maximum(fwd_pkts - 1, 1)
    bwd_iat_mean = np.where(bwd_pkts > 0, duration / np.maximum(bwd_pkts - 1, 1), 0.0)

    active_mean = duration * rng.uniform(0.05, 0.4, n_rows)
    active_std = active_mean * rng.uniform(0.05, 0.3, n_rows)
    active_max = active_mean * rng.uniform(1.1, 2.0, n_rows)
    active_min = active_mean * rng.uniform(0.1, 0.9, n_rows)
    idle_mean = duration * rng.uniform(0.01, 0.2, n_rows) * idle_scale
    idle_std = idle_mean * rng.uniform(0.05, 0.3, n_rows)
    idle_max = idle_mean * rng.uniform(1.1, 2.0, n_rows)
    idle_min = idle_mean * rng.uniform(0.0, 0.9, n_rows)

    fwd_header_len = fwd_pkts * rng.integers(20, 41, n_rows)
    bwd_header_len = bwd_pkts * rng.integers(20, 41, n_rows)
    init_win_fwd = rng.integers(0, 65536, n_rows).astype(float)
    init_win_bwd = np.where(
        bwd_pkts > 0, rng.integers(0, 65536, n_rows).astype(float), -1.0
    )

    values: dict[str, np.ndarray] = {
        "Flow Duration": duration,
        "Total Fwd Packets": fwd_pkts,
        "Total Backward Packets": bwd_pkts,
        "Total Length of Fwd Packets": fwd_bytes,
        "Total Length of Bwd Packets": bwd_bytes,
        "Fwd Packet Length Max": fwd_pkt_max,
        "Fwd Packet Length Min": fwd_pkt_min,
        "Fwd Packet Length Mean": fwd_pkt_mean,
        "Fwd Packet Length Std": fwd_pkt_std,
        "Bwd Packet Length Max": bwd_pkt_max,
        "Bwd Packet Length Min": bwd_pkt_min,
        "Bwd Packet Length Mean": bwd_pkt_mean,
        "Bwd Packet Length Std": bwd_pkt_std,
        "Flow Bytes/s": total_bytes / seconds,
        "Flow Packets/s": total_pkts / seconds,
        "Flow IAT Mean": flow_iat_mean,
        "Flow IAT Std": flow_iat_mean * rng.uniform(0.05, 0.6, n_rows),
        "Flow IAT Max": duration,
        "Flow IAT Min": np.minimum(flow_iat_mean, rng.integers(0, 1000, n_rows)),
        "Fwd IAT Total": duration,
        "Fwd IAT Mean": fwd_iat_mean,
        "Fwd IAT Std": fwd_iat_mean * rng.uniform(0.05, 0.6, n_rows),
        "Fwd IAT Max": duration,
        "Fwd IAT Min": np.minimum(fwd_iat_mean, rng.integers(0, 1000, n_rows)),
        "Bwd IAT Total": np.where(bwd_pkts > 0, duration, 0.0),
        "Bwd IAT Mean": bwd_iat_mean,
        "Bwd IAT Std": bwd_iat_mean * rng.uniform(0.05, 0.6, n_rows),
        "Bwd IAT Max": np.where(bwd_pkts > 0, duration, 0.0),
        "Bwd IAT Min": np.where(
            bwd_pkts > 0, np.minimum(bwd_iat_mean, rng.integers(0, 1000, n_rows)), 0.0
        ),
        "Fwd PSH Flags": psh,
        "Bwd PSH Flags": (psh * (bwd_pkts > 0)).astype(float),
        "Fwd URG Flags": urg,
        "Bwd URG Flags": (urg * (bwd_pkts > 0)).astype(float),
        "Fwd Header Length": fwd_header_len,
        "Bwd Header Length": bwd_header_len,
        "Fwd Packets/s": fwd_pkts / seconds,
        "Bwd Packets/s": bwd_pkts / seconds,
        "Min Packet Length": np.minimum(fwd_pkt_min, np.where(bwd_pkts > 0, bwd_pkt_min, fwd_pkt_min)),
        "Max Packet Length": np.maximum(fwd_pkt_max, bwd_pkt_max),
        "Packet Length Mean": _safe_divide(total_bytes, total_pkts),
        "Packet Length Std": fwd_pkt_std,
        "Packet Length Variance": fwd_pkt_std**2,
        "FIN Flag Count": fin,
        "SYN Flag Count": syn,
        "RST Flag Count": rst,
        "PSH Flag Count": psh,
        "ACK Flag Count": ack,
        "URG Flag Count": urg,
        "CWE Flag Count": cwr,
        "ECE Flag Count": ece,
        "Down/Up Ratio": _safe_divide(bwd_pkts, fwd_pkts),
        "Average Packet Size": _safe_divide(total_bytes, total_pkts),
        "Avg Fwd Segment Size": fwd_pkt_mean,
        "Avg Bwd Segment Size": bwd_pkt_mean,
        "Fwd Avg Bytes/Bulk": np.zeros(n_rows),
        "Fwd Avg Packets/Bulk": np.zeros(n_rows),
        "Fwd Avg Bulk Rate": np.zeros(n_rows),
        "Bwd Avg Bytes/Bulk": np.zeros(n_rows),
        "Bwd Avg Packets/Bulk": np.zeros(n_rows),
        "Bwd Avg Bulk Rate": np.zeros(n_rows),
        "Subflow Fwd Packets": fwd_pkts,
        "Subflow Fwd Bytes": fwd_bytes,
        "Subflow Bwd Packets": bwd_pkts,
        "Subflow Bwd Bytes": bwd_bytes,
        "Init_Win_bytes_forward": init_win_fwd,
        "Init_Win_bytes_backward": init_win_bwd,
        "act_data_pkt_fwd": np.maximum(fwd_pkts - 1, 0),
        "min_seg_size_forward": rng.integers(20, 65, n_rows).astype(float),
        "Active Mean": active_mean,
        "Active Std": active_std,
        "Active Max": active_max,
        "Active Min": active_min,
        "Idle Mean": idle_mean,
        "Idle Std": idle_std,
        "Idle Max": idle_max,
        "Idle Min": idle_min,
    }

    frame = pd.DataFrame(values, index=pd.RangeIndex(n_rows))
    missing = [c for c in CANONICAL_FEATURES if c not in frame.columns]
    if missing:
        raise RuntimeError(f"Synthetic generator forgot feature(s): {missing}")

    flow_ids = [
        f"{i:08d}-{src_ips[i]}-{dst_ips[i]}-{src_ports[i]}-{dst_ports[i]}-{protocols[i]}"
        for i in range(n_rows)
    ]
    metadata = pd.DataFrame(
        {
            "Flow ID": flow_ids,
            "Src IP": src_ips,
            "Dst IP": dst_ips,
            "Src Port": src_ports,
            "Dst Port": dst_ports,
            "Protocol": protocols,
            "Timestamp": timestamps,
        },
        index=frame.index,
    )
    label_frame = pd.DataFrame({LABEL_COLUMN: labels_array}, index=frame.index)
    return pd.concat(
        [metadata, frame.loc[:, list(CANONICAL_FEATURES)], label_frame], axis=1
    )


def _ordered_output(df: pd.DataFrame) -> pd.DataFrame:
    missing = [c for c in METADATA_COLUMNS if c not in df.columns]
    missing += [c for c in CANONICAL_FEATURES if c not in df.columns]
    if missing:
        raise ValueError(f"Synthetic frame is missing column(s): {missing}")
    return df.loc[:, list(METADATA_COLUMNS) + list(CANONICAL_FEATURES) + [LABEL_COLUMN]]


def write_cicids_style_csv(
    df: pd.DataFrame,
    path: str | Path,
    *,
    leading_spaces: bool = True,
    duplicate_fwd_header: bool = True,
    encoding: str = "utf-8",
) -> Path:
    """Write a CSV that mimics the messy CICIDS2017 relabel headers."""
    source = _ordered_output(df)
    out = pd.DataFrame(index=source.index)
    for canonical, raw in _RAW_METADATA_NAMES.items():
        out[raw] = source[canonical]
    for feature in CANONICAL_FEATURES:
        out[feature] = source[feature]
    if duplicate_fwd_header:
        out["Fwd Header Length.1"] = source["Fwd Header Length"]
    out[LABEL_COLUMN] = source[LABEL_COLUMN]

    if leading_spaces:
        out.columns = [f" {name}" for name in out.columns]
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(destination, index=False, encoding=encoding)
    return destination


def write_runtime_style_csv(
    df: pd.DataFrame,
    path: str | Path,
    *,
    include_label: bool = False,
    encoding: str = "utf-8",
) -> Path:
    """Write CICFlowMeter-like runtime output (canonical names, no label)."""
    columns = list(METADATA_COLUMNS) + list(CANONICAL_FEATURES)
    if include_label:
        columns.append(LABEL_COLUMN)
    missing = [c for c in columns if c not in df.columns]
    if missing:
        raise ValueError(f"Synthetic frame is missing column(s): {missing}")
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    df.loc[:, columns].to_csv(destination, index=False, encoding=encoding)
    return destination


def make_synthetic_day_file(
    raw_dir: str | Path,
    day: str,
    *,
    benign: int = 200,
    attacks: Mapping[str, int] | None = None,
    seed: int = 0,
    filename: str | None = None,
) -> Path:
    """Create one CICIDS-style CSV for a weekday."""
    counts: dict[str, int] = {"BENIGN": benign}
    counts.update(attacks or {})
    total = sum(counts.values())
    frame = synthetic_flows(total, seed=seed, labels=counts, day=day)
    target = Path(raw_dir) / (filename or f"{str(day).capitalize()}-synthetic.csv")
    return write_cicids_style_csv(frame, target)


def make_synthetic_dataset(
    raw_dir: str | Path,
    day_map_path: str | Path,
    *,
    benign_per_day: int = 300,
    attacks_per_day: Mapping[str, Mapping[str, int]] | None = None,
    seed: int = 1234,
    include_ambiguous_tuesday: bool = False,
) -> Path:
    """Create a full Mon–Fri synthetic dataset plus a ``day_map.yaml``."""
    raw = Path(raw_dir)
    raw.mkdir(parents=True, exist_ok=True)
    attack_plan = SYNTHETIC_ATTACKS if attacks_per_day is None else attacks_per_day
    raw_days: dict[str, list[str]] = {}

    for index, day in enumerate(WEEKDAYS):
        counts: dict[str, int] = {"BENIGN": benign_per_day}
        counts.update(dict(attack_plan.get(day, {})))
        if include_ambiguous_tuesday and day == "tuesday":
            counts["Attempted"] = 5
        frame = synthetic_flows(
            sum(counts.values()),
            seed=seed + index * 1000,
            labels=counts,
            day=day,
        )
        filename = f"{day.capitalize()}-synthetic.csv"
        write_cicids_style_csv(frame, raw / filename)
        raw_days[day] = [filename]

    map_path = Path(day_map_path)
    map_path.parent.mkdir(parents=True, exist_ok=True)
    with map_path.open("w", encoding="utf-8") as handle:
        yaml.safe_dump({"days": raw_days}, handle, sort_keys=False)
    return map_path
