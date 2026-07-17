#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BENCH_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
REPO_DIR="$(cd -- "${BENCH_DIR}/.." && pwd)"
ART_DIR="${BENCH_DIR}/artifacts"
RPT_DIR="${BENCH_DIR}/reports/current"
DATASET="${BENCH_DIR}/dataset.json"
rm -rf "${RPT_DIR}"
mkdir -p "${RPT_DIR}"

cleanup() {
    docker compose -f "${REPO_DIR}/docker-compose.yml" down >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

while IFS=$'\t' read -r proj cve; do
    stem="${proj}-${cve}"
    art="${ART_DIR}/${proj}/${cve}"
    
    echo "================================================================"
    echo "[*] Analyzing: ${proj} / ${cve} ($(date +%H:%M:%S))"
    echo "================================================================"
    
    PATCHPOC_OUTPUT_DIR="${art}" docker compose \
      -f "${REPO_DIR}/docker-compose.yml" \
      up -d --wait diff-server binql-server
    
    # Run analysis
    uv run patchpoc \
        --vuln "${art}/vuln/${stem}-vuln.BinExport" \
        --patched "${art}/patched/${stem}-patched.BinExport" \
        --output "${art}" \
        --cve "$cve" \
        --count 10 \
        --skip-preprocessing \
        --env-file "${REPO_DIR}/.env" \
        --output-json "${RPT_DIR}/${stem}.json" \
        -v 2>&1 | tee "${RPT_DIR}/${stem}.log"
    
    if [ -f "${RPT_DIR}/${stem}.json" ]; then
        echo "[+] ${proj} analysis DONE - JSON report saved"
    else
        echo "[-] ${proj} analysis completed but no JSON report"
    fi
    echo ""
done < <(python3 "${SCRIPT_DIR}/dataset_rows.py" --dataset "${DATASET}" "$@")

echo "================================================================"
echo "[+] All analyses complete!"
echo "================================================================"
ls -lh "${RPT_DIR}"/*.json 2>/dev/null
