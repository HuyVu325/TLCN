from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.features import (
    EmptyFlowFileError,
    FeatureError,
    FlowPreprocessor,
    PreprocessorSettings,
    ProtocolError,
    SchemaError,
    TimestampError,
    TimestampSettings,
    analyze_columns,
    coerce_and_clean_features,
    flow_end_times,
    normalize_columns,
    normalize_protocol,
    parse_timestamps,
    read_flow_csv,
    resolve_column_name,
    utc_iso,
)
from src.schema import (
    ALL_CANONICAL_COLUMNS,
    CANONICAL_FEATURES,
    LABEL_COLUMN,
    METADATA_COLUMNS,
)
from src.synthetic import (
    synthetic_flows,
    write_cicids_style_csv,
    write_runtime_style_csv,
)


# ---------------------------------------------------------------------------
# Schema / column normalisation
# ---------------------------------------------------------------------------


def test_schema_contract():
    assert len(CANONICAL_FEATURES) == 76
    assert len(set(CANONICAL_FEATURES)) == 76
    assert not set(CANONICAL_FEATURES) & set(METADATA_COLUMNS)
    assert LABEL_COLUMN not in CANONICAL_FEATURES
    assert "Fwd Header Length.1" not in CANONICAL_FEATURES
    assert "Flow ID" not in CANONICAL_FEATURES
    assert "Timestamp" not in CANONICAL_FEATURES


ACTUAL_CICIDS2017_HEADER = [
    "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp",
    "Flow Duration", "Total Fwd Packet", "Total Bwd packets",
    "Total Length of Fwd Packet", "Total Length of Bwd Packet",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Fwd Packet Length Std", "Bwd Packet Length Max", "Bwd Packet Length Min",
    "Bwd Packet Length Mean", "Bwd Packet Length Std", "Flow Bytes/s",
    "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max",
    "Flow IAT Min", "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std",
    "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Total", "Bwd IAT Mean",
    "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags",
    "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags", "Fwd Header Length",
    "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s", "Packet Length Min",
    "Packet Length Max", "Packet Length Mean", "Packet Length Std",
    "Packet Length Variance", "FIN Flag Count", "SYN Flag Count",
    "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "CWR Flag Count", "ECE Flag Count", "Down/Up Ratio", "Average Packet Size",
    "Fwd Segment Size Avg", "Bwd Segment Size Avg", "Fwd Bytes/Bulk Avg",
    "Fwd Packet/Bulk Avg", "Fwd Bulk Rate Avg", "Bwd Bytes/Bulk Avg",
    "Bwd Packet/Bulk Avg", "Bwd Bulk Rate Avg", "Subflow Fwd Packets",
    "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "FWD Init Win Bytes", "Bwd Init Win Bytes", "Fwd Act Data Pkts",
    "Fwd Seg Size Min", "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min", "Label",
]


def test_actual_cicids2017_relabel_header_maps(flows, tmp_path: Path):
    assert len(ACTUAL_CICIDS2017_HEADER) == 84
    resolved = {raw: resolve_column_name(raw) for raw in ACTUAL_CICIDS2017_HEADER}
    assert all(canonical is not None for canonical in resolved.values()), resolved
    assert set(resolved.values()) == set(ALL_CANONICAL_COLUMNS)

    out = pd.DataFrame(index=flows.index)
    for raw, canonical in resolved.items():
        out[raw] = flows[canonical]
    path = tmp_path / "actual-header.csv"
    out.to_csv(path, index=False, encoding="utf-8-sig")

    loaded = read_flow_csv(
        path, require_metadata=True, require_label=True
    )
    assert list(loaded.columns) == (
        list(METADATA_COLUMNS) + list(CANONICAL_FEATURES) + [LABEL_COLUMN]
    )
    assert loaded["Dst Port"].tolist() == flows["Dst Port"].tolist()
    assert loaded["Fwd Header Length"].tolist() == flows["Fwd Header Length"].tolist()


def test_normalize_cicids_style_header(tmp_path: Path, flows):
    path = write_cicids_style_csv(flows, tmp_path / "Monday.csv")
    loaded = read_flow_csv(path, require_metadata=True, require_label=True)

    expected = list(METADATA_COLUMNS) + list(CANONICAL_FEATURES) + [LABEL_COLUMN]
    assert list(loaded.columns) == expected
    assert "Fwd Header Length.1" not in loaded.columns
    assert loaded["Src IP"].iloc[0] == flows["Src IP"].iloc[0]
    assert loaded["Dst IP"].iloc[0] == flows["Dst IP"].iloc[0]
    assert loaded["Flow Duration"].dtype == np.float64
    assert loaded[LABEL_COLUMN].iloc[0] == "BENIGN"


def test_normalize_runtime_style_header(tmp_path: Path, flows):
    path = write_runtime_style_csv(flows, tmp_path / "runtime.csv")
    loaded = read_flow_csv(path, require_metadata=True, require_label=False)
    assert list(loaded.columns) == list(METADATA_COLUMNS) + list(CANONICAL_FEATURES)
    assert loaded["Protocol"].iloc[0] in {"TCP", "UDP"}
    assert LABEL_COLUMN not in loaded.columns


def test_missing_feature_raises(tmp_path: Path, flows):
    path = tmp_path / "missing.csv"
    flows.drop(columns=["Flow Duration"]).to_csv(path, index=False)
    with pytest.raises(SchemaError, match="Flow Duration"):
        read_flow_csv(path, require_metadata=True)


def test_unknown_column_raises_by_default(tmp_path: Path, flows):
    path = tmp_path / "extra.csv"
    columns = list(METADATA_COLUMNS) + list(CANONICAL_FEATURES) + ["Mystery"]
    flows.assign(Mystery=1).loc[:, columns].to_csv(path, index=False)
    with pytest.raises(SchemaError, match="Mystery"):
        read_flow_csv(path, require_metadata=True)

    loaded = read_flow_csv(
        path, require_metadata=True, allow_extra_columns=True
    )
    assert "Mystery" in loaded.columns


def test_conflicting_alias_raises(tmp_path: Path, flows):
    path = tmp_path / "conflict.csv"
    duplicate = flows.copy()
    duplicate["Source IP"] = duplicate["Src IP"]
    duplicate.to_csv(path, index=False)
    with pytest.raises(SchemaError, match="both map"):
        read_flow_csv(path, require_metadata=True)


def test_duplicate_header_length_dropped_regardless_of_order(flows):
    frame = flows.copy()
    frame["Fwd Header Length.1"] = frame["Fwd Header Length"]
    base = "Fwd Header Length"
    duplicate = "Fwd Header Length.1"
    order = [duplicate] + [c for c in frame.columns if c not in {base, duplicate}] + [base]
    normalized = normalize_columns(frame.loc[:, order])
    assert "Fwd Header Length.1" not in normalized.columns
    assert "Fwd Header Length" in normalized.columns


def test_duplicate_raw_header_raises(flows):
    duplicate = flows.copy()
    columns = list(duplicate.columns)
    columns[columns.index("Src IP")] = "Flow ID"
    duplicate.columns = columns
    with pytest.raises(SchemaError, match="duplicate raw column"):
        normalize_columns(duplicate)


def test_ignored_column_is_dropped(tmp_path: Path, flows):
    path = tmp_path / "ignored.csv"
    extra = flows.copy()
    extra.insert(0, "Unnamed: 0", range(len(extra)))
    extra.to_csv(path, index=False)
    loaded = read_flow_csv(
        path,
        require_metadata=True,
        ignored_columns=["Unnamed: 0"],
    )
    assert "Unnamed: 0" not in loaded.columns


def test_empty_and_header_only_files(tmp_path: Path, flows):
    empty = tmp_path / "empty.csv"
    empty.write_bytes(b"")
    with pytest.raises(EmptyFlowFileError):
        read_flow_csv(empty)

    header_only = tmp_path / "header.csv"
    header_only.write_text(",".join(flows.columns) + "\n", encoding="utf-8")
    with pytest.raises(EmptyFlowFileError):
        read_flow_csv(header_only)


def test_latin1_fallback(tmp_path: Path, flows):
    path = tmp_path / "latin1.csv"
    frame = flows.copy()
    frame[LABEL_COLUMN] = frame[LABEL_COLUMN].astype(object)
    frame.loc[frame.index[0], LABEL_COLUMN] = "BENIGN_é"
    path.write_bytes(frame.to_csv(index=False).encode("latin-1"))
    loaded = read_flow_csv(path, require_metadata=True, require_label=True)
    assert loaded[LABEL_COLUMN].iloc[0] == "BENIGN_é"


def test_analyze_columns_reports_schema(tmp_path: Path, flows):
    header = [
        " Flow ID",
        " Src IP",
        " Destination Port",
        " Flow Duration",
        " Fwd Header Length",
        " Fwd Header Length.1",
        " NotAColumn",
    ]
    analysis = analyze_columns(header)
    assert "Flow ID" not in analysis.missing_metadata
    assert {"Dst IP", "Src Port", "Protocol", "Timestamp"} <= set(
        analysis.missing_metadata
    )
    assert "Flow Duration" not in analysis.missing_features
    assert "Idle Min" in analysis.missing_features
    assert "Fwd Header Length" not in analysis.missing_features
    assert " NotAColumn" in analysis.unknown_columns
    assert " Fwd Header Length.1" in analysis.dropped_columns
    assert not analysis.ready_for_training
    assert not analysis.ready_for_runtime


# ---------------------------------------------------------------------------
# Cleaning / imputation / log1p
# ---------------------------------------------------------------------------


def test_inf_and_nan_use_training_median():
    frame = synthetic_flows(5, seed=3, labels={"BENIGN": 5})
    frame.loc[2, "Flow Duration"] = np.inf
    frame.loc[3, "Flow Duration"] = np.nan
    frame.loc[0, "Flow Duration"] = 10.0
    frame.loc[1, "Flow Duration"] = 20.0
    frame.loc[4, "Flow Duration"] = 40.0
    # cleaned values: 10, 20, 40 -> median 20
    pre = FlowPreprocessor.fit(frame, PreprocessorSettings())
    assert pre.medians["Flow Duration"] == pytest.approx(20.0)

    transformed = pre.transform(frame)
    assert transformed.loc[2, "Flow Duration"] == pytest.approx(20.0)
    assert transformed.loc[3, "Flow Duration"] == pytest.approx(20.0)
    assert np.isfinite(transformed.to_numpy()).all()


def test_negative_values_are_invalid_except_window_bytes():
    frame = synthetic_flows(5, seed=4, labels={"BENIGN": 5})
    frame["Flow Duration"] = [10.0, 20.0, 30.0, 40.0, 50.0]
    frame.loc[2, "Flow Duration"] = -5.0
    frame.loc[1, "Init_Win_bytes_forward"] = -1.0
    cleaned, stats = coerce_and_clean_features(frame)
    assert stats.negative["Flow Duration"] == 1
    assert cleaned.loc[2, "Flow Duration"] != cleaned.loc[2, "Flow Duration"]  # NaN
    assert cleaned.loc[1, "Init_Win_bytes_forward"] == -1.0

    pre = FlowPreprocessor.fit(frame, PreprocessorSettings())
    transformed = pre.transform(frame)
    assert transformed.loc[2, "Flow Duration"] == pytest.approx(30.0)
    assert transformed.loc[1, "Init_Win_bytes_forward"] == -1.0


def test_non_numeric_is_coerced_not_zero():
    frame = synthetic_flows(4, seed=5, labels={"BENIGN": 4})
    frame["Flow Duration"] = ["10", "not-a-number", "30", "40"]
    cleaned, stats = coerce_and_clean_features(frame)
    assert stats.non_numeric["Flow Duration"] == 1
    assert pd.isna(cleaned.loc[1, "Flow Duration"])


def test_nan_policy_drop_keeps_index_subset():
    frame = synthetic_flows(5, seed=6, labels={"BENIGN": 5})
    frame["Flow Duration"] = [10.0, np.nan, 30.0, 40.0, 50.0]
    settings = PreprocessorSettings(nan_policy="drop")
    pre = FlowPreprocessor.fit(frame, settings)
    transformed = pre.transform(frame)
    assert len(transformed) == 4
    assert 1 not in transformed.index
    assert list(transformed.columns) == list(CANONICAL_FEATURES)


def test_all_nan_feature_fit_raises():
    frame = synthetic_flows(4, seed=7, labels={"BENIGN": 4})
    frame["Flow Duration"] = np.nan
    with pytest.raises(FeatureError, match="no finite training values"):
        FlowPreprocessor.fit(frame, PreprocessorSettings())


def test_log1p_is_optional():
    frame = synthetic_flows(6, seed=8, labels={"BENIGN": 6})
    frame["Flow Duration"] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]

    plain = FlowPreprocessor.fit(frame, PreprocessorSettings(log1p=False))
    assert plain.transform(frame)["Flow Duration"].iloc[0] == pytest.approx(1.0)

    logged = FlowPreprocessor.fit(frame, PreprocessorSettings(log1p=True))
    out = logged.transform(frame)
    assert out["Flow Duration"].iloc[0] == pytest.approx(np.log1p(1.0))
    assert out["Flow Duration"].iloc[-1] == pytest.approx(np.log1p(6.0))
    assert logged.to_dict()["log1p"] is True


def test_preprocessor_artifact_roundtrip_and_feature_check(tmp_path: Path):
    frame = synthetic_flows(20, seed=9, labels={"BENIGN": 20})
    pre = FlowPreprocessor.fit(frame, PreprocessorSettings())
    artifact = tmp_path / "preprocessor.joblib"
    pre.save(artifact)
    loaded = FlowPreprocessor.load(artifact)
    assert loaded.to_dict() == pre.to_dict()

    bad = pre.to_dict()
    bad["feature_columns"] = list(reversed(bad["feature_columns"]))
    with pytest.raises(FeatureError, match="feature list"):
        FlowPreprocessor.from_dict(bad)

    missing = pre.to_dict()
    del missing["medians"]["Flow Duration"]
    with pytest.raises(FeatureError, match="median"):
        FlowPreprocessor.from_dict(missing)


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------


def test_dayfirst_and_source_timezone_conversion():
    settings = TimestampSettings(source_timezone="America/Moncton")
    parsed = parse_timestamps(
        pd.Series(["3/7/2017 9:00", "7/7/2017 3:30"]), settings
    )
    assert str(parsed.dtype) == "datetime64[ns, UTC]"
    assert parsed.iloc[0].isoformat() == "2017-07-03T12:00:00+00:00"
    assert parsed.iloc[1].isoformat() == "2017-07-07T06:30:00+00:00"


def test_mixed_timestamp_formats():
    settings = TimestampSettings()
    parsed = parse_timestamps(
        pd.Series(["7/7/2017 3:30", "2017-07-08 00:00:00"]), settings
    )
    assert parsed.iloc[0] == pd.Timestamp("2017-07-07T06:30:00Z")
    assert parsed.iloc[1] == pd.Timestamp("2017-07-08T03:00:00Z")


def test_cicids_ampm_timestamp():
    settings = TimestampSettings()
    parsed = parse_timestamps(
        pd.Series(["03/07/2017 01:56:34 PM", "03/07/2017 12:05:00 AM"]),
        settings,
    )
    assert parsed.iloc[0] == pd.Timestamp("2017-07-03T16:56:34Z")
    assert parsed.iloc[1] == pd.Timestamp("2017-07-03T03:05:00Z")


def test_unparseable_timestamp_raises_and_coerces():
    settings = TimestampSettings()
    values = pd.Series(["not-a-date", "7/7/2017 3:30"])
    with pytest.raises(TimestampError, match="could not be parsed"):
        parse_timestamps(values, settings)
    coerced = parse_timestamps(values, settings, on_error="coerce")
    assert pd.isna(coerced.iloc[0])


def test_epoch_timestamps_seconds_and_milliseconds():
    settings = TimestampSettings()
    seconds = parse_timestamps(pd.Series([1_500_000_000]), settings)
    assert seconds.iloc[0] == pd.Timestamp("2017-07-14T02:40:00Z")
    milliseconds = parse_timestamps(pd.Series([1_500_000_000_000]), settings)
    assert milliseconds.iloc[0] == pd.Timestamp("2017-07-14T02:40:00Z")


def test_flow_end_time_and_iso_format():
    starts = pd.Series([pd.Timestamp("2017-07-03T12:00:00Z")])
    ends = flow_end_times(starts, [1_500_000])
    assert ends.iloc[0] == pd.Timestamp("2017-07-03T12:00:01.500Z")
    formatted = utc_iso(ends)
    assert formatted.iloc[0] == "2017-07-03T12:00:01.500000Z"


def test_negative_duration_raises():
    starts = pd.Series([pd.Timestamp("2017-07-03T12:00:00Z")])
    with pytest.raises(FeatureError, match="Flow Duration"):
        flow_end_times(starts, [-1])


# ---------------------------------------------------------------------------
# Protocol
# ---------------------------------------------------------------------------


def test_protocol_normalisation():
    result = normalize_protocol(
        pd.Series(["TCP", "udp", "6", 17]),
        {"TCP": 6, "UDP": 17, "ICMP": 1},
    )
    assert result.tolist() == [6, 17, 6, 17]
    assert str(result.dtype) == "Int64"

    with pytest.raises(ProtocolError, match="unknown protocol"):
        normalize_protocol(pd.Series(["SCTP"]), {"TCP": 6})
