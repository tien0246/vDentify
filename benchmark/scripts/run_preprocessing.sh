#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BENCH_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
REPO_DIR="$(cd -- "${BENCH_DIR}/.." && pwd)"
BIN_DIR="${BENCH_DIR}/binaries"
ART_DIR="${BENCH_DIR}/artifacts"
DATASET="${BENCH_DIR}/dataset.json"

while IFS=$'\t' read -r proj cve; do
    vuln="${BIN_DIR}/${proj}-${cve}-vuln"
    patched="${BIN_DIR}/${proj}-${cve}-patched"
    out="${ART_DIR}/${proj}/${cve}"
    if [[ ! -f "${vuln}" || ! -f "${patched}" ]]; then
        echo "[-] Missing benchmark pair for ${proj} ${cve}" >&2
        exit 1
    fi
    mkdir -p "$out"
    
    echo "================================================================"
    echo "[*] Preprocessing: ${proj} (${cve})"
    echo "================================================================"
    
    uv run patchpoc \
        --vuln "${vuln}" \
        --patched "${patched}" \
        --output "${out}" \
        --preprocess-only \
        --env-file "${REPO_DIR}/.env" \
        2>&1 | tee "${out}/preprocess.log"
    
    echo "[+] ${proj} preprocessing complete"
    echo ""
done < <(python3 "${SCRIPT_DIR}/dataset_rows.py" --dataset "${DATASET}" "$@")
