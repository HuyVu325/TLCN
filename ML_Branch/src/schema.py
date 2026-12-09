"""Canonical flow schema shared by training, evaluation and runtime detection.

The model input is *only* the statistical feature vector produced by
CICFlowMeter.  Flow identifiers (5-tuple, timestamps, CICFlowMeter flow id and
labels) are metadata: they must never be fed to Isolation Forest, but they are
kept so alerts can be correlated with the Snort branch.

Column names in CICIDS2017 (relabelled by Engelen et al., 2021) and in
CICFlowMeter runtime output are inconsistent (leading spaces, ``Source IP`` vs
``Src IP``, Python-style snake_case, the duplicated ``Fwd Header Length.1``
column, ...).  ``src.features`` normalises every source to the names below.
"""

from __future__ import annotations

from typing import Sequence

# ---------------------------------------------------------------------------
# Metadata columns: kept for alerts/correlation, never used as model input.
# Order matters for generated documents and for deterministic CSV output.
# ---------------------------------------------------------------------------
METADATA_COLUMNS: tuple[str, ...] = (
    "Flow ID",
    "Src IP",
    "Dst IP",
    "Src Port",
    "Dst Port",
    "Protocol",
    "Timestamp",
)

LABEL_COLUMN = "Label"

# CICIDS2017 contains the header length twice.  The second copy is an artefact
# and must be dropped (requirement: remove duplicate columns).
DUPLICATE_FEATURE_COLUMNS: tuple[str, ...] = ("Fwd Header Length.1",)

# CICFlowMeter 4.0 (Engelen et al. build) emits extra columns that are not
# part of the 76-feature CICIDS2017 relabel schema and are not model inputs.
# Ignore them so runtime extraction stays compatible with the trained model
# (the 96-feature vector is unchanged).
RUNTIME_IGNORED_COLUMNS: tuple[str, ...] = (
    "Fwd RST Flags",
    "Bwd RST Flags",
    "Bwd Act Data Pkts",
    "Bwd Seg Size Min",
    "ICMP Code",
    "ICMP Type",
    "Fwd TCP Retrans. Count",
    "Bwd TCP Retrans. Count",
    "Total TCP Retrans. Count",
    "Total Connection Flow Time",
)

# ---------------------------------------------------------------------------
# Canonical model features (CICFlowMeter / CICIDS2017), in stable order.
# 76 unique numeric features.  The label and every identifier are excluded.
# ---------------------------------------------------------------------------
CANONICAL_FEATURES: tuple[str, ...] = (
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
)

FEATURE_COUNT = len(CANONICAL_FEATURES)

# ---------------------------------------------------------------------------
# Optional behavioural context features (config: context.enabled)
# ---------------------------------------------------------------------------
# These are derived by grouping flows by source IP inside a tumbling window
# (default 60 s) and aggregating behaviour.  Raw identifiers (IPs, ports,
# 5-tuple) are NEVER fed to the model; only counts/ratios/means are.
CONTEXT_FEATURES: tuple[str, ...] = (
    "ctx_flow_count_60s",
    "ctx_unique_dst_ips_60s",
    "ctx_unique_dst_ports_60s",
    "ctx_unique_ports_per_flow_60s",
    "ctx_syn_count_60s",
    "ctx_syn_ratio_60s",
    "ctx_rst_ratio_60s",
    "ctx_fin_ratio_60s",
    "ctx_short_flow_ratio_60s",
    "ctx_one_packet_flow_ratio_60s",
    "ctx_failed_ratio_60s",
    "ctx_flow_rate_60s",
    "ctx_mean_bytes_per_flow_60s",
    "ctx_mean_packets_per_flow_60s",
    "ctx_mean_duration_60s",
    "ctx_bytes_per_second_60s",
    "ctx_port_21_count_60s",
    "ctx_port_22_count_60s",
    "ctx_port_23_count_60s",
    "ctx_port_3389_count_60s",
)

# Service-port ratios are only used by the window-level behavioural models
# (not by the flow-level 96-feature model).
SERVICE_RATIO_FEATURES: tuple[str, ...] = (
    "ctx_port_21_ratio_60s",
    "ctx_port_22_ratio_60s",
    "ctx_port_23_ratio_60s",
    "ctx_port_3389_ratio_60s",
)
WINDOW_CONTEXT_FEATURES: tuple[str, ...] = (
    CONTEXT_FEATURES + SERVICE_RATIO_FEATURES
)

MODEL_FEATURES: tuple[str, ...] = CANONICAL_FEATURES + CONTEXT_FEATURES
CONTEXT_FEATURE_COUNT = len(CONTEXT_FEATURES)


def valid_model_feature_columns(columns: Sequence[str]) -> bool:
    """Only the plain 76-feature schema or the full context-augmented schema."""
    values = tuple(str(v) for v in columns)
    return values == CANONICAL_FEATURES or values == MODEL_FEATURES

# ---------------------------------------------------------------------------
# Negative values
# ---------------------------------------------------------------------------
# CICFlowMeter uses -1 in the initial TCP window-size fields when a direction
# has no packets.  Those sentinels are meaningful; negative values elsewhere
# (durations, lengths, rates, IATs, ...) are invalid and are turned into NaN.
ALLOW_NEGATIVE_FEATURES: tuple[str, ...] = (
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
)

# ---------------------------------------------------------------------------
# Optional log1p transform (config: preprocessing.log1p)
# ---------------------------------------------------------------------------
# Heavy-tailed, non-negative magnitude features.  The transform is applied
# after cleaning/imputation, and the effective list is persisted in metadata.
DEFAULT_LOG1P_FEATURES: tuple[str, ...] = (
    "Flow Duration",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Subflow Fwd Bytes",
    "Subflow Bwd Bytes",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
)

# ---------------------------------------------------------------------------
# Aliases: raw column name -> canonical name.
# Keys are compared after removing the BOM/outer whitespace, collapsing
# internal whitespace and case-folding.
# ---------------------------------------------------------------------------
COLUMN_ALIASES: dict[str, str] = {
    # -- metadata ----------------------------------------------------------
    "flow id": "Flow ID",
    "flowid": "Flow ID",
    "flow_id": "Flow ID",
    "source ip": "Src IP",
    "sourceip": "Src IP",
    "src ip": "Src IP",
    "src_ip": "Src IP",
    "destination ip": "Dst IP",
    "destinationip": "Dst IP",
    "dst ip": "Dst IP",
    "dst_ip": "Dst IP",
    "source port": "Src Port",
    "src port": "Src Port",
    "src_port": "Src Port",
    "destination port": "Dst Port",
    "dst port": "Dst Port",
    "dst_port": "Dst Port",
    "proto": "Protocol",
    "time_stamp": "Timestamp",
    "label": "Label",
    # -- feature spelling variants ----------------------------------------
    # CICIDS2017 relabel (Engelen et al.) uses slightly different names from
    # the CICFlowMeter section below; both are normalised to one schema.
    "total fwd packet": "Total Fwd Packets",
    "total bwd packets": "Total Backward Packets",
    "total length of fwd packet": "Total Length of Fwd Packets",
    "total length of bwd packet": "Total Length of Bwd Packets",
    "packet length min": "Min Packet Length",
    "packet length max": "Max Packet Length",
    "fwd segment size avg": "Avg Fwd Segment Size",
    "bwd segment size avg": "Avg Bwd Segment Size",
    "fwd bytes/bulk avg": "Fwd Avg Bytes/Bulk",
    "fwd packet/bulk avg": "Fwd Avg Packets/Bulk",
    "fwd bulk rate avg": "Fwd Avg Bulk Rate",
    "bwd bytes/bulk avg": "Bwd Avg Bytes/Bulk",
    "bwd packet/bulk avg": "Bwd Avg Packets/Bulk",
    "bwd bulk rate avg": "Bwd Avg Bulk Rate",
    "fwd init win bytes": "Init_Win_bytes_forward",
    "bwd init win bytes": "Init_Win_bytes_backward",
    "fwd act data pkts": "act_data_pkt_fwd",
    "fwd seg size min": "min_seg_size_forward",
    "cwr flag count": "CWE Flag Count",  # fixed spelling in some CICFlowMeter builds
    # -- python cicflowmeter snake_case output ----------------------------
    "flow_duration": "Flow Duration",
    "tot_fwd_pkts": "Total Fwd Packets",
    "tot_bwd_pkts": "Total Backward Packets",
    "totlen_fwd_pkts": "Total Length of Fwd Packets",
    "totlen_bwd_pkts": "Total Length of Bwd Packets",
    "fwd_pkt_len_max": "Fwd Packet Length Max",
    "fwd_pkt_len_min": "Fwd Packet Length Min",
    "fwd_pkt_len_mean": "Fwd Packet Length Mean",
    "fwd_pkt_len_std": "Fwd Packet Length Std",
    "bwd_pkt_len_max": "Bwd Packet Length Max",
    "bwd_pkt_len_min": "Bwd Packet Length Min",
    "bwd_pkt_len_mean": "Bwd Packet Length Mean",
    "bwd_pkt_len_std": "Bwd Packet Length Std",
    "flow_byts_s": "Flow Bytes/s",
    "flow_pkts_s": "Flow Packets/s",
    "flow_iat_mean": "Flow IAT Mean",
    "flow_iat_std": "Flow IAT Std",
    "flow_iat_max": "Flow IAT Max",
    "flow_iat_min": "Flow IAT Min",
    "fwd_iat_tot": "Fwd IAT Total",
    "fwd_iat_mean": "Fwd IAT Mean",
    "fwd_iat_std": "Fwd IAT Std",
    "fwd_iat_max": "Fwd IAT Max",
    "fwd_iat_min": "Fwd IAT Min",
    "bwd_iat_tot": "Bwd IAT Total",
    "bwd_iat_mean": "Bwd IAT Mean",
    "bwd_iat_std": "Bwd IAT Std",
    "bwd_iat_max": "Bwd IAT Max",
    "bwd_iat_min": "Bwd IAT Min",
    "fwd_psh_flags": "Fwd PSH Flags",
    "bwd_psh_flags": "Bwd PSH Flags",
    "fwd_urg_flags": "Fwd URG Flags",
    "bwd_urg_flags": "Bwd URG Flags",
    "fwd_header_len": "Fwd Header Length",
    "bwd_header_len": "Bwd Header Length",
    "fwd_pkts_s": "Fwd Packets/s",
    "bwd_pkts_s": "Bwd Packets/s",
    "pkt_len_min": "Min Packet Length",
    "pkt_len_max": "Max Packet Length",
    "pkt_len_mean": "Packet Length Mean",
    "pkt_len_std": "Packet Length Std",
    "pkt_len_var": "Packet Length Variance",
    "fin_flag_cnt": "FIN Flag Count",
    "syn_flag_cnt": "SYN Flag Count",
    "rst_flag_cnt": "RST Flag Count",
    "psh_flag_cnt": "PSH Flag Count",
    "ack_flag_cnt": "ACK Flag Count",
    "urg_flag_cnt": "URG Flag Count",
    "cwr_flag_cnt": "CWE Flag Count",
    "ece_flag_cnt": "ECE Flag Count",
    "down_up_ratio": "Down/Up Ratio",
    "pkt_size_avg": "Average Packet Size",
    "fwd_seg_size_avg": "Avg Fwd Segment Size",
    "bwd_seg_size_avg": "Avg Bwd Segment Size",
    "fwd_byts_b_avg": "Fwd Avg Bytes/Bulk",
    "fwd_pkts_b_avg": "Fwd Avg Packets/Bulk",
    "fwd_blk_rate_avg": "Fwd Avg Bulk Rate",
    "bwd_byts_b_avg": "Bwd Avg Bytes/Bulk",
    "bwd_pkts_b_avg": "Bwd Avg Packets/Bulk",
    "bwd_blk_rate_avg": "Bwd Avg Bulk Rate",
    "subflow_fwd_pkts": "Subflow Fwd Packets",
    "subflow_fwd_byts": "Subflow Fwd Bytes",
    "subflow_bwd_pkts": "Subflow Bwd Packets",
    "subflow_bwd_byts": "Subflow Bwd Bytes",
    "init_fwd_win_byts": "Init_Win_bytes_forward",
    "init_bwd_win_byts": "Init_Win_bytes_backward",
    "fwd_act_data_pkts": "act_data_pkt_fwd",
    "fwd_seg_size_min": "min_seg_size_forward",
    "active_mean": "Active Mean",
    "active_std": "Active Std",
    "active_max": "Active Max",
    "active_min": "Active Min",
    "idle_mean": "Idle Mean",
    "idle_std": "Idle Std",
    "idle_max": "Idle Max",
    "idle_min": "Idle Min",
}

# CICFlowMeter column names include the CWR flag as "CWE" (a known typo).
# Keep the canonical spelling for compatibility with the CICIDS2017 files.

ALL_CANONICAL_COLUMNS: tuple[str, ...] = METADATA_COLUMNS + CANONICAL_FEATURES + (LABEL_COLUMN,)

assert len(CANONICAL_FEATURES) == FEATURE_COUNT
assert len(set(CANONICAL_FEATURES)) == FEATURE_COUNT
assert not set(CANONICAL_FEATURES) & set(METADATA_COLUMNS)
assert LABEL_COLUMN not in CANONICAL_FEATURES and LABEL_COLUMN not in METADATA_COLUMNS
assert set(ALLOW_NEGATIVE_FEATURES) <= set(CANONICAL_FEATURES)
assert set(DEFAULT_LOG1P_FEATURES) <= set(CANONICAL_FEATURES)
assert not set(DEFAULT_LOG1P_FEATURES) & set(ALLOW_NEGATIVE_FEATURES)
assert len(set(CONTEXT_FEATURES)) == len(CONTEXT_FEATURES) == CONTEXT_FEATURE_COUNT
assert not set(CONTEXT_FEATURES) & set(CANONICAL_FEATURES)
assert len(set(WINDOW_CONTEXT_FEATURES)) == len(WINDOW_CONTEXT_FEATURES)
assert not set(SERVICE_RATIO_FEATURES) & set(CONTEXT_FEATURES)
