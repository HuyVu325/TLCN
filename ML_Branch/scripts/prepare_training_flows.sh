#!/usr/bin/env bash
# Prepare training flows for train.mode A (relabel CSV) or B (pcap -> 60 s).
# Thin wrapper around src/prepare_training.py; reads mode from config.yaml
# unless --mode is given.
#
# Usage:
#   bash scripts/prepare_training_flows.sh [--mode A|B] [--pcap PATH]
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [[ -x ".venv/Scripts/python.exe" ]]; then
  PYTHON=".venv/Scripts/python.exe"
elif [[ -x ".venv/bin/python" ]]; then
  PYTHON=".venv/bin/python"
else
  PYTHON="${PYTHON:-python}"
fi

exec "${PYTHON}" -m src.prepare_training "$@"
