#!/bin/bash
set -euo pipefail

BIN_DIR="/home/hah4/projects/patchpoc/benchmark/binaries"
ART_DIR="/home/hah4/projects/patchpoc/benchmark/artifacts"
BINEXPORT_FIX="/home/hah4/projects/patchpoc/preprocessor/pipeline/binexport.py"

PROJECTS=("curl" "openssl" "libtiff" "libxml2" "openjpeg")

for proj in "${PROJECTS[@]}"; do
    echo "================================================================"
    echo "[*] Preprocessing: ${proj}"
    echo "================================================================"
    
    out="${ART_DIR}/${proj}"
    sudo rm -rf "$out" 2>/dev/null || true
    mkdir -p "$out"
    
    # Run full preprocessing with idapro fix
    docker run --rm --entrypoint bash \
      -v "${BIN_DIR}:/data/input" \
      -v "${out}:/data/output" \
      -v "${BINEXPORT_FIX}:/app/pipeline/binexport.py:ro" \
      patchpoc-preprocessor -c "
pip uninstall -y idapro 2>/dev/null
python /app/scripts/preprocess.py \
  --vuln /data/input/${proj}-vuln \
  --patched /data/input/${proj}-patched \
  --output /data/output
" 2>&1 | tee "${ART_DIR}/${proj}_preprocess.log"
    
    if [ $? -eq 0 ]; then
        echo "[+] ${proj} preprocessing DONE"
    else
        echo "[-] ${proj} preprocessing FAILED"
    fi
    echo ""
done

echo "================================================================"
echo "[+] All preprocessing complete!"
echo "================================================================"
for proj in "${PROJECTS[@]}"; do
    echo "${proj}:"
    find "${ART_DIR}/${proj}" -name "*.BinExport" -o -name "*.BinDiff" -o -name "codeql-database.yml" 2>/dev/null | sed 's/^/  /'
done
