#!/bin/bash
set -euo pipefail

BENCH_DIR="/home/hah4/projects/patchpoc/benchmark"
BIN_DIR="${BENCH_DIR}/binaries"
ART_DIR="${BENCH_DIR}/artifacts"

declare -A PROJECTS
PROJECTS=(
    ["curl"]="CVE-2023-38545"
    ["openssl"]="CVE-2022-0778"
    ["libtiff"]="CVE-2023-3316"
    ["libxml2"]="CVE-2022-40303"
    ["openjpeg"]="CVE-2021-29338"
)

for proj in "${!PROJECTS[@]}"; do
    cve="${PROJECTS[$proj]}"
    out="${ART_DIR}/${proj}"
    mkdir -p "$out"
    
    echo "================================================================"
    echo "[*] Preprocessing: ${proj} (${cve})"
    echo "================================================================"
    
    patchpoc \
        --vuln "${BIN_DIR}/${proj}-vuln" \
        --patched "${BIN_DIR}/${proj}-patched" \
        --output "$out" \
        --cve "$cve" \
        --count 10 \
        -v 2>&1 | tee "${ART_DIR}/${proj}_log.txt"
    
    echo "[+] ${proj} preprocessing complete"
    echo ""
done
