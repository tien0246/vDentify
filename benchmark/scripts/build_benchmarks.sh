#!/bin/bash
# PatchPOC Benchmark - Build vulnerable and patched binaries
# Uses same projects as Patch2QL paper (Wang et al., 2024)
set -euo pipefail

BENCH_DIR="/home/hah4/projects/patchpoc/benchmark"
BIN_DIR="${BENCH_DIR}/binaries"
SRC_DIR="/tmp/benchmark_src"
mkdir -p "$BIN_DIR" "$SRC_DIR"

build_project() {
    local name="$1"
    local repo="$2"
    local vuln_tag="$3"
    local patched_tag="$4"
    local binary_name="$5"
    local build_cmd="$6"
    local binary_rel_path="$7"

    echo "================================================================"
    echo "[*] Building ${name}: ${vuln_tag} (vuln) -> ${patched_tag} (patched)"
    echo "================================================================"

    cd "$SRC_DIR"
    
    if [ ! -d "${name}" ]; then
        echo "[+] Cloning ${repo}..."
        git clone --quiet "$repo" "${name}"
    fi
    
    cd "${name}"
    
    # Build vulnerable version
    echo "[+] Checking out vulnerable version: ${vuln_tag}"
    git checkout -f "${vuln_tag}" 2>/dev/null
    git clean -fdx -q 2>/dev/null || true
    echo "[+] Building vulnerable version..."
    eval "$build_cmd"
    if [ -f "${binary_rel_path}" ]; then
        cp "${binary_rel_path}" "${BIN_DIR}/${name}-vuln"
        echo "[+] Vulnerable binary: ${BIN_DIR}/${name}-vuln ($(du -h ${BIN_DIR}/${name}-vuln | cut -f1))"
    else
        echo "[-] ERROR: Binary not found at ${binary_rel_path}"
        return 1
    fi

    # Build patched version
    echo "[+] Checking out patched version: ${patched_tag}"
    git checkout -f "${patched_tag}" 2>/dev/null
    git clean -fdx -q 2>/dev/null || true
    echo "[+] Building patched version..."
    eval "$build_cmd"
    if [ -f "${binary_rel_path}" ]; then
        cp "${binary_rel_path}" "${BIN_DIR}/${name}-patched"
        echo "[+] Patched binary: ${BIN_DIR}/${name}-patched ($(du -h ${BIN_DIR}/${name}-patched | cut -f1))"
    else
        echo "[-] ERROR: Binary not found at ${binary_rel_path}"
        return 1
    fi

    echo "[+] ${name} done!"
    echo ""
}

# ============================================================
# Dataset: Selected CVEs from Patch2QL paper (Wang et al., 2024)
# Projects: curl, OpenSSL, libtiff, libxml2, openjpeg
# Criteria: real CVEs, C language, clear patch commits
# ============================================================

# 1. curl / CVE-2023-38545 (SOCKS5 heap buffer overflow, CVSS 9.8)
# Vuln: 8.3.0 | Patch: 8.4.0
build_project "curl" \
    "https://github.com/curl/curl.git" \
    "curl-8_3_0" \
    "curl-8_4_0" \
    "curl" \
    "autoreconf -fi -q && ./configure --quiet --without-ssl --without-libpsl --disable-shared && make -j$(nproc) -s" \
    "src/curl"

# 2. OpenSSL / CVE-2022-0778 (BN_mod_sqrt infinite loop DoS, CVSS 7.5)
# Vuln: 1.1.1m | Patch: 1.1.1n
build_project "openssl" \
    "https://github.com/openssl/openssl.git" \
    "OpenSSL_1_1_1m" \
    "OpenSSL_1_1_1n" \
    "openssl" \
    "./Configure linux-x86_64 no-shared no-asm -static && make -j$(nproc) -s" \
    "apps/openssl"

# 3. libtiff / CVE-2023-3316 (NULL deref via crafted TIFF, CVSS 6.5)
# Vuln: v4.5.0 | Patch: v4.5.1
build_project "libtiff" \
    "https://gitlab.com/libtiff/libtiff.git" \
    "v4.5.0" \
    "v4.5.1" \
    "tiffinfo" \
    "cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -Djpeg=OFF -Dzstd=OFF -Dlzma=OFF -Dwebp=OFF -Djbig=OFF -Dlerc=OFF -Dzlib=OFF . && cmake --build build -j$(nproc)" \
    "build/tools/tiffinfo"

# 4. libxml2 / CVE-2022-40303 (integer overflow in xmlBuf, CVSS 7.5)
# Vuln: v2.10.2 | Patch: v2.10.3
build_project "libxml2" \
    "https://gitlab.gnome.org/GNOME/libxml2.git" \
    "v2.10.2" \
    "v2.10.3" \
    "xmllint" \
    "cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DLIBXML2_WITH_PYTHON=OFF -DLIBXML2_WITH_LZMA=OFF -DLIBXML2_WITH_ZLIB=OFF . && cmake --build build -j$(nproc)" \
    "build/xmllint"

# 5. openjpeg / CVE-2021-29338 (integer overflow in opj_t1_encode, CVSS 5.5)
# Vuln: v2.4.0 | Patch: v2.5.0
build_project "openjpeg" \
    "https://github.com/uclouvain/openjpeg.git" \
    "v2.4.0" \
    "v2.5.0" \
    "opj_decompress" \
    "cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF . && cmake --build build -j$(nproc)" \
    "build/bin/opj_decompress"

echo "================================================================"
echo "[+] All binaries built successfully!"
echo "================================================================"
ls -lh "${BIN_DIR}/"
