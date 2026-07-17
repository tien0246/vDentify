#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

if [[ -n "${PATCHPOC_PYTHON:-}" ]]; then
    PYTHON_BIN="${PATCHPOC_PYTHON}"
elif [[ -x "${REPO_DIR}/.venv/bin/python3" ]]; then
    PYTHON_BIN="${REPO_DIR}/.venv/bin/python3"
else
    PYTHON_BIN="python3"
fi

exec "${PYTHON_BIN}" "${SCRIPT_DIR}/build_benchmarks.py" "$@"
