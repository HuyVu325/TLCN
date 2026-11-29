#!/usr/bin/env bash
# Run Snort 3 in offline mode against a pcap file.
# Usage: ./run_snort_pcap.sh <file.pcap>
set -euo pipefail

PCAP="${1:?usage: ./run_snort_pcap.sh <file.pcap>}"
SNORT_CONF="/usr/local/etc/snort/snort.lua"
LOG_DIR="/var/log/snort/pcap"

sudo mkdir -p "$LOG_DIR"

echo "Replaying $PCAP through Snort 3 ..."
echo "  alerts : $LOG_DIR/alert_fast.txt"
echo "           $LOG_DIR/alert_json.txt"

sudo snort -c "$SNORT_CONF" -r "$PCAP" -l "$LOG_DIR" -k none
