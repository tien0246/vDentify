#!/bin/bash
# PatchPOC Benchmark - Build vulnerable and patched binaries
# Build benchmark binaries for PatchPOC evaluation dataset (52 CVEs, 8 projects)
# 52 CVEs across 8 projects: curl, openssl, libtiff, libxml2, openjpeg, ffmpeg, php-src, binutils
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BENCH_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN_DIR="${BENCH_DIR}/binaries"
SRC_DIR="/tmp/benchmark_src"
mkdir -p "$BIN_DIR" "$SRC_DIR"

# Allow building a subset by specifying project names as arguments
FILTER_PROJECTS="${*:-}"

build_project() {
    local name="$1"
    local repo="$2"
    local vuln_tag="$3"
    local patched_tag="$4"
    local binary_name="$5"
    local build_cmd="$6"
    local binary_rel_path="$7"
    local cve="${8:-}"

    # If filter is set, skip projects not in the filter
    if [ -n "$FILTER_PROJECTS" ]; then
        if ! echo "$FILTER_PROJECTS" | grep -qw "$name"; then
            return 0
        fi
    fi

    echo "================================================================"
    echo "[*] Building ${name} (${cve}): ${vuln_tag} (vuln) -> ${patched_tag} (patched)"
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
    local out_name="${name}-${cve}-vuln"
    if [ -f "${binary_rel_path}" ]; then
        cp "${binary_rel_path}" "${BIN_DIR}/${out_name}"
        echo "[+] Vulnerable binary: ${BIN_DIR}/${out_name} ($(du -h "${BIN_DIR}/${out_name}" | cut -f1))"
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
    local out_name_patched="${name}-${cve}-patched"
    if [ -f "${binary_rel_path}" ]; then
        cp "${binary_rel_path}" "${BIN_DIR}/${out_name_patched}"
        echo "[+] Patched binary: ${BIN_DIR}/${out_name_patched} ($(du -h "${BIN_DIR}/${out_name_patched}" | cut -f1))"
    else
        echo "[-] ERROR: Binary not found at ${binary_rel_path}"
        return 1
    fi

    echo "[+] ${name} (${cve}) done!"
    echo ""
}

# ============================================================
# Build commands (reusable per project)
# ============================================================
CURL_BUILD="autoreconf -fi -q && ./configure --quiet --without-ssl --without-libpsl --disable-shared && make -j\$(nproc) -s"
OPENSSL_1_1_BUILD="./Configure linux-x86_64 no-shared no-asm -static && make -j\$(nproc) -s"
OPENSSL_3_BUILD="./Configure linux-x86_64 no-shared no-asm && make -j\$(nproc) -s"
OPENSSL_1_0_BUILD="./Configure linux-x86_64 no-shared no-asm && make -j\$(nproc) -s"
LIBTIFF_BUILD="cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -Djpeg=OFF -Dzstd=OFF -Dlzma=OFF -Dwebp=OFF -Djbig=OFF -Dlerc=OFF -Dzlib=OFF . && cmake --build build -j\$(nproc)"
LIBXML2_BUILD="cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DLIBXML2_WITH_PYTHON=OFF -DLIBXML2_WITH_LZMA=OFF -DLIBXML2_WITH_ZLIB=OFF . && cmake --build build -j\$(nproc)"
OPENJPEG_BUILD="cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF . && cmake --build build -j\$(nproc)"
FFMPEG_BUILD="./configure --disable-shared --enable-static --disable-doc --disable-programs --enable-ffmpeg --disable-ffplay --disable-ffprobe && make -j\$(nproc) -s"
PHP_BUILD="./buildconf --force && ./configure --disable-all --enable-cli --disable-shared --quiet && make -j\$(nproc) -s"
BINUTILS_BUILD="mkdir -p build && cd build && ../configure --disable-shared --disable-nls --quiet && make -j\$(nproc) -s"

# ============================================================
# CURL (6 CVEs)
# ============================================================

build_project "curl" \
    "https://github.com/curl/curl.git" \
    "curl-8_3_0" "curl-8_4_0" \
    "curl" "$CURL_BUILD" "src/curl" \
    "CVE-2023-38545"

build_project "curl" \
    "https://github.com/curl/curl.git" \
    "curl-7_88_0" "curl-7_88_1" \
    "curl" "$CURL_BUILD" "src/curl" \
    "CVE-2023-27535"

build_project "curl" \
    "https://github.com/curl/curl.git" \
    "curl-7_78_0" "curl-7_79_0" \
    "curl" "$CURL_BUILD" "src/curl" \
    "CVE-2021-22945"

build_project "curl" \
    "https://github.com/curl/curl.git" \
    "curl-7_82_0" "curl-7_83_1" \
    "curl" "$CURL_BUILD" "src/curl" \
    "CVE-2022-27781"

build_project "curl" \
    "https://github.com/curl/curl.git" \
    "curl-7_85_0" "curl-7_86_0" \
    "curl" "$CURL_BUILD" "src/curl" \
    "CVE-2022-32221"

build_project "curl" \
    "https://github.com/curl/curl.git" \
    "curl-8_0_0" "curl-8_1_0" \
    "curl" "$CURL_BUILD" "src/curl" \
    "CVE-2023-28321"

# ============================================================
# OPENSSL (8 CVEs)
# ============================================================

build_project "openssl" \
    "https://github.com/openssl/openssl.git" \
    "OpenSSL_1_1_1m" "OpenSSL_1_1_1n" \
    "openssl" "$OPENSSL_1_1_BUILD" "apps/openssl" \
    "CVE-2022-0778"

build_project "openssl" \
    "https://github.com/openssl/openssl.git" \
    "openssl-3.0.6" "openssl-3.0.7" \
    "openssl" "$OPENSSL_3_BUILD" "apps/openssl" \
    "CVE-2022-3602"

build_project "openssl" \
    "https://github.com/openssl/openssl.git" \
    "openssl-3.0.6" "openssl-3.0.7" \
    "openssl" "$OPENSSL_3_BUILD" "apps/openssl" \
    "CVE-2022-3786"

build_project "openssl" \
    "https://github.com/openssl/openssl.git" \
    "OpenSSL_1_1_1j" "OpenSSL_1_1_1k" \
    "openssl" "$OPENSSL_1_1_BUILD" "apps/openssl" \
    "CVE-2021-3449"

build_project "openssl" \
    "https://github.com/openssl/openssl.git" \
    "OpenSSL_1_1_1k" "OpenSSL_1_1_1l" \
    "openssl" "$OPENSSL_1_1_BUILD" "apps/openssl" \
    "CVE-2021-3711"

build_project "openssl" \
    "https://github.com/openssl/openssl.git" \
    "openssl-3.0.4" "openssl-3.0.5" \
    "openssl" "$OPENSSL_3_BUILD" "apps/openssl" \
    "CVE-2022-2274"

build_project "openssl" \
    "https://github.com/openssl/openssl.git" \
    "openssl-3.0.7" "openssl-3.0.8" \
    "openssl" "$OPENSSL_3_BUILD" "apps/openssl" \
    "CVE-2023-0286"

build_project "openssl" \
    "https://github.com/openssl/openssl.git" \
    "OpenSSL_1_0_1f" "OpenSSL_1_0_1g" \
    "openssl" "$OPENSSL_1_0_BUILD" "apps/openssl" \
    "CVE-2014-0160"

# ============================================================
# LIBTIFF (7 CVEs)
# ============================================================

build_project "libtiff" \
    "https://gitlab.com/libtiff/libtiff.git" \
    "v4.5.0" "v4.5.1" \
    "tiffinfo" "$LIBTIFF_BUILD" "build/tools/tiffinfo" \
    "CVE-2023-3316"

build_project "libtiff" \
    "https://gitlab.com/libtiff/libtiff.git" \
    "v4.4.0" "v4.5.0" \
    "tiffinfo" "$LIBTIFF_BUILD" "build/tools/tiffinfo" \
    "CVE-2022-3970"

build_project "libtiff" \
    "https://gitlab.com/libtiff/libtiff.git" \
    "v4.5.0" "v4.5.1" \
    "tiffinfo" "$LIBTIFF_BUILD" "build/tools/tiffinfo" \
    "CVE-2023-26965"

build_project "libtiff" \
    "https://gitlab.com/libtiff/libtiff.git" \
    "v4.5.0" "v4.5.1" \
    "tiffinfo" "$LIBTIFF_BUILD" "build/tools/tiffinfo" \
    "CVE-2023-2908"

build_project "libtiff" \
    "https://gitlab.com/libtiff/libtiff.git" \
    "v4.3.0" "v4.4.0" \
    "tiffcrop" "$LIBTIFF_BUILD" "build/tools/tiffcrop" \
    "CVE-2022-2056"

build_project "libtiff" \
    "https://gitlab.com/libtiff/libtiff.git" \
    "v4.5.1" "v4.6.0" \
    "tiffinfo" "$LIBTIFF_BUILD" "build/tools/tiffinfo" \
    "CVE-2023-40745"

build_project "libtiff" \
    "https://gitlab.com/libtiff/libtiff.git" \
    "v4.5.1" "v4.6.0" \
    "raw2tiff" "$LIBTIFF_BUILD" "build/tools/raw2tiff" \
    "CVE-2023-41175"

# ============================================================
# LIBXML2 (7 CVEs)
# ============================================================

build_project "libxml2" \
    "https://gitlab.gnome.org/GNOME/libxml2.git" \
    "v2.10.2" "v2.10.3" \
    "xmllint" "$LIBXML2_BUILD" "build/xmllint" \
    "CVE-2022-40303"

build_project "libxml2" \
    "https://gitlab.gnome.org/GNOME/libxml2.git" \
    "v2.10.2" "v2.10.3" \
    "xmllint" "$LIBXML2_BUILD" "build/xmllint" \
    "CVE-2022-40304"

build_project "libxml2" \
    "https://gitlab.gnome.org/GNOME/libxml2.git" \
    "v2.9.13" "v2.9.14" \
    "xmllint" "$LIBXML2_BUILD" "build/xmllint" \
    "CVE-2022-29824"

build_project "libxml2" \
    "https://gitlab.gnome.org/GNOME/libxml2.git" \
    "v2.9.12" "v2.9.13" \
    "xmllint" "$LIBXML2_BUILD" "build/xmllint" \
    "CVE-2022-23308"

build_project "libxml2" \
    "https://gitlab.gnome.org/GNOME/libxml2.git" \
    "v2.10.3" "v2.10.4" \
    "xmllint" "$LIBXML2_BUILD" "build/xmllint" \
    "CVE-2023-28484"

build_project "libxml2" \
    "https://gitlab.gnome.org/GNOME/libxml2.git" \
    "v2.10.3" "v2.10.4" \
    "xmllint" "$LIBXML2_BUILD" "build/xmllint" \
    "CVE-2023-29469"

build_project "libxml2" \
    "https://gitlab.gnome.org/GNOME/libxml2.git" \
    "v2.9.11" "v2.9.12" \
    "xmllint" "$LIBXML2_BUILD" "build/xmllint" \
    "CVE-2021-3541"

# ============================================================
# OPENJPEG (5 CVEs)
# ============================================================

build_project "openjpeg" \
    "https://github.com/uclouvain/openjpeg.git" \
    "v2.4.0" "v2.5.0" \
    "opj_decompress" "$OPENJPEG_BUILD" "build/bin/opj_decompress" \
    "CVE-2021-29338"

build_project "openjpeg" \
    "https://github.com/uclouvain/openjpeg.git" \
    "v2.3.1" "v2.4.0" \
    "opj_decompress" "$OPENJPEG_BUILD" "build/bin/opj_decompress" \
    "CVE-2020-27814"

build_project "openjpeg" \
    "https://github.com/uclouvain/openjpeg.git" \
    "v2.3.1" "v2.4.0" \
    "opj_decompress" "$OPENJPEG_BUILD" "build/bin/opj_decompress" \
    "CVE-2020-27841"

build_project "openjpeg" \
    "https://github.com/uclouvain/openjpeg.git" \
    "v2.4.0" "v2.5.0" \
    "opj_decompress" "$OPENJPEG_BUILD" "build/bin/opj_decompress" \
    "CVE-2022-1122"

build_project "openjpeg" \
    "https://github.com/uclouvain/openjpeg.git" \
    "v2.4.0" "v2.5.0" \
    "opj_decompress" "$OPENJPEG_BUILD" "build/bin/opj_decompress" \
    "CVE-2021-3575"

# ============================================================
# FFMPEG (8 CVEs)
# ============================================================

build_project "ffmpeg" \
    "https://git.ffmpeg.org/ffmpeg.git" \
    "n5.1.2" "n5.1.3" \
    "ffmpeg" "$FFMPEG_BUILD" "ffmpeg" \
    "CVE-2022-3109"

build_project "ffmpeg" \
    "https://git.ffmpeg.org/ffmpeg.git" \
    "n5.1.2" "n5.1.3" \
    "ffmpeg" "$FFMPEG_BUILD" "ffmpeg" \
    "CVE-2022-3341"

build_project "ffmpeg" \
    "https://git.ffmpeg.org/ffmpeg.git" \
    "n5.1" "n5.1.3" \
    "ffmpeg" "$FFMPEG_BUILD" "ffmpeg" \
    "CVE-2022-48434"

build_project "ffmpeg" \
    "https://git.ffmpeg.org/ffmpeg.git" \
    "n4.2.2" "n4.2.3" \
    "ffmpeg" "$FFMPEG_BUILD" "ffmpeg" \
    "CVE-2020-22015"

build_project "ffmpeg" \
    "https://git.ffmpeg.org/ffmpeg.git" \
    "n4.2.2" "n4.2.3" \
    "ffmpeg" "$FFMPEG_BUILD" "ffmpeg" \
    "CVE-2020-22021"

build_project "ffmpeg" \
    "https://git.ffmpeg.org/ffmpeg.git" \
    "n4.2.2" "n4.2.3" \
    "ffmpeg" "$FFMPEG_BUILD" "ffmpeg" \
    "CVE-2020-22025"

build_project "ffmpeg" \
    "https://git.ffmpeg.org/ffmpeg.git" \
    "n4.2" "n4.2.1" \
    "ffmpeg" "$FFMPEG_BUILD" "ffmpeg" \
    "CVE-2020-20453"

build_project "ffmpeg" \
    "https://git.ffmpeg.org/ffmpeg.git" \
    "n4.4" "n4.4.1" \
    "ffmpeg" "$FFMPEG_BUILD" "ffmpeg" \
    "CVE-2021-38291"

# ============================================================
# PHP-SRC (5 CVEs)
# ============================================================

build_project "php-src" \
    "https://github.com/php/php-src.git" \
    "php-8.1.21" "php-8.1.22" \
    "php" "$PHP_BUILD" "sapi/cli/php" \
    "CVE-2023-3824"

build_project "php-src" \
    "https://github.com/php/php-src.git" \
    "php-8.1.7" "php-8.1.8" \
    "php" "$PHP_BUILD" "sapi/cli/php" \
    "CVE-2022-31626"

build_project "php-src" \
    "https://github.com/php/php-src.git" \
    "php-8.1.7" "php-8.1.8" \
    "php" "$PHP_BUILD" "sapi/cli/php" \
    "CVE-2022-31625"

build_project "php-src" \
    "https://github.com/php/php-src.git" \
    "php-8.3.7" "php-8.3.8" \
    "php" "$PHP_BUILD" "sapi/cli/php" \
    "CVE-2024-4577"

build_project "php-src" \
    "https://github.com/php/php-src.git" \
    "php-8.1.0" "php-8.1.2" \
    "php" "$PHP_BUILD" "sapi/cli/php" \
    "CVE-2021-21708"

# ============================================================
# BINUTILS (6 CVEs)
# ============================================================

build_project "binutils" \
    "https://sourceware.org/git/binutils-gdb.git" \
    "binutils-2_38" "binutils-2_39" \
    "objdump" "$BINUTILS_BUILD" "build/binutils/objdump" \
    "CVE-2022-38533"

build_project "binutils" \
    "https://sourceware.org/git/binutils-gdb.git" \
    "binutils-2_37" "binutils-2_38" \
    "objdump" "$BINUTILS_BUILD" "build/binutils/objdump" \
    "CVE-2021-45078"

build_project "binutils" \
    "https://sourceware.org/git/binutils-gdb.git" \
    "binutils-2_39" "binutils-2_40" \
    "objdump" "$BINUTILS_BUILD" "build/binutils/objdump" \
    "CVE-2022-4285"

build_project "binutils" \
    "https://sourceware.org/git/binutils-gdb.git" \
    "binutils-2_40" "binutils-2_41" \
    "objdump" "$BINUTILS_BUILD" "build/binutils/objdump" \
    "CVE-2023-1972"

build_project "binutils" \
    "https://sourceware.org/git/binutils-gdb.git" \
    "binutils-2_34" "binutils-2_35" \
    "objdump" "$BINUTILS_BUILD" "build/binutils/objdump" \
    "CVE-2020-16592"

build_project "binutils" \
    "https://sourceware.org/git/binutils-gdb.git" \
    "binutils-2_39" "binutils-2_40" \
    "objdump" "$BINUTILS_BUILD" "build/binutils/objdump" \
    "CVE-2023-25584"

echo "================================================================"
echo "[+] All benchmark binaries built successfully!"
echo "[+] Total CVEs: 52 across 8 projects"
echo "================================================================"
ls -lh "${BIN_DIR}/"
