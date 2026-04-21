#!/bin/bash
set -euo pipefail

BENCH_DIR="/home/hah4/projects/patchpoc/benchmark"
ART_DIR="${BENCH_DIR}/artifacts"
RPT_DIR="${BENCH_DIR}/reports"

declare -A CVES
CVES=(
    ["curl"]="CVE-2023-38545"
    ["openssl"]="CVE-2022-0778"
    ["libtiff"]="CVE-2023-3316"
    ["libxml2"]="CVE-2022-40303"
    ["openjpeg"]="CVE-2021-29338"
)

declare -A VULN_BINS
VULN_BINS=(
    ["curl"]="curl-vuln"
    ["openssl"]="openssl-vuln"
    ["libtiff"]="libtiff-vuln"
    ["libxml2"]="libxml2-vuln"
    ["openjpeg"]="openjpeg-vuln"
)

declare -A PATCHED_BINS
PATCHED_BINS=(
    ["curl"]="curl-patched"
    ["openssl"]="openssl-patched"
    ["libtiff"]="libtiff-patched"
    ["libxml2"]="libxml2-patched"
    ["openjpeg"]="openjpeg-patched"
)

for proj in curl openssl libtiff libxml2 openjpeg; do
    cve="${CVES[$proj]}"
    vuln="${VULN_BINS[$proj]}"
    patched="${PATCHED_BINS[$proj]}"
    art="${ART_DIR}/${proj}"
    
    echo "================================================================"
    echo "[*] Analyzing: ${proj} / ${cve} ($(date +%H:%M:%S))"
    echo "================================================================"
    
    # Restart MCP servers with project-specific data
    docker stop patchpoc-diff-server-1 patchpoc-binql-server-1 2>/dev/null || true
    sleep 2
    
    docker run --rm -d --name patchpoc-diff-server-1 \
      -v "${art}:/data/output:ro" \
      -p 8891:8891 \
      patchpoc-diff-server 2>/dev/null
    
    docker run --rm -d --name patchpoc-binql-server-1 \
      -v "${art}:/data/output:ro" \
      -p 8892:8892 \
      patchpoc-binql-server 2>/dev/null
    
    # Wait for servers
    sleep 5
    for i in $(seq 1 10); do
        if curl -sf http://localhost:8891/mcp 2>/dev/null && curl -sf http://localhost:8892/mcp 2>/dev/null; then
            echo "[+] MCP servers ready"
            break
        fi
        sleep 2
    done
    
    # Run analysis
    patchpoc \
        --vuln "${art}/vuln/${vuln}.BinExport" \
        --patched "${art}/patched/${patched}.BinExport" \
        --output "${art}" \
        --cve "$cve" \
        --count 10 \
        --skip-preprocessing \
        --output-json "${RPT_DIR}/${proj}.json" \
        -v 2>&1 | tee "${RPT_DIR}/${proj}_analysis.log"
    
    if [ -f "${RPT_DIR}/${proj}.json" ]; then
        echo "[+] ${proj} analysis DONE - JSON report saved"
    else
        echo "[-] ${proj} analysis completed but no JSON report"
    fi
    echo ""
done

echo "================================================================"
echo "[+] All analyses complete!"
echo "================================================================"
ls -lh "${RPT_DIR}"/*.json 2>/dev/null
