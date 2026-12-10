#!/usr/bin/env bash
# Build a deterministic SHA-256 manifest of the raw CICIDS2017 files.
# The raw directory is only read; the manifest is written outside it.
#
# Usage:
#   scripts/make_manifest.sh [raw_dir] [output_manifest]
#
# Defaults:
#   raw_dir        = data/cicids2017_relabel/raw
#   output         = data/cicids2017_relabel/MANIFEST.sha256
#
# Format (sha256sum compatible):
#   <64-hex-hash>  ./<relative/path>
#
# train.py looks up the hash of every training file in this manifest.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

RAW_DIR="${1:-${ROOT_DIR}/data/cicids2017_relabel/raw}"
OUT_FILE="${2:-${ROOT_DIR}/data/cicids2017_relabel/MANIFEST.sha256}"

if [[ ! -d "${RAW_DIR}" ]]; then
  echo "ERROR: raw directory not found: ${RAW_DIR}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  HASH_CMD=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  HASH_CMD=(shasum -a 256)
else
  echo "ERROR: neither sha256sum nor shasum is available" >&2
  exit 1
fi

mkdir -p "$(dirname "${OUT_FILE}")"
TMP_FILE="${OUT_FILE}.tmp.$$"
trap 'rm -f "${TMP_FILE}"' EXIT

# Sort bytewise for reproducible output; paths are relative to RAW_DIR.
# Normalise the separator to two spaces: some Windows/MSYS builds emit
# "<hash> *./file" (binary marker), while the documented format is
# "<hash>  ./file".  Paths keep their "./" prefix.
(
  cd "${RAW_DIR}"
  find . -type f -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 -r "${HASH_CMD[@]}" \
    | sed -E 's/^([0-9a-fA-F]{64}) [ *]/\1  /' > "${TMP_FILE}"
)

mv "${TMP_FILE}" "${OUT_FILE}"
trap - EXIT

COUNT="$(wc -l < "${OUT_FILE}" | tr -d '[:space:]')"
echo "Wrote ${COUNT} hash(es) to ${OUT_FILE}"
if [[ "${COUNT}" == "0" ]]; then
  echo "WARNING: no files found under ${RAW_DIR}" >&2
fi
