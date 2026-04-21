# Docker Preprocessing

The preprocessing phase runs all computationally heavy binary analysis inside a Docker container. This must complete before any agent starts.

## Overview

```
Input Binaries → IDA Analysis → Parallel Branches → Output Artifacts
                                   │          │
                               Branch A   Branch B
                               BinDiff    CodeQL DB
```

## Dockerfile Architecture

The preprocessor uses a **4-stage multi-stage build** to minimize the final image size:

| Stage | Base | Purpose |
|-------|------|---------|
| `base` | `python:3.13-slim` | System dependencies |
| `hcli-installer` | `base` | Hex-Rays CLI tool installation |
| `ida-installer` | `base` | IDA Pro 9.3 installation via hcli |
| `codeql-installer` | `base` | CodeQL CLI v2.16.0 download |
| `final` | `base` | Combines IDA + CodeQL + Python pipeline |

> **Platform constraint:** `--platform=linux/amd64` — IDA Pro does not support ARM64 Linux.

### Build

```bash
# Requires preprocessor/assets/ to contain IDA installer files
make docker-build-preprocessor

# Or directly:
docker build -t patchpoc-preprocessor preprocessor/
```

### Required Build Assets

Place in `preprocessor/assets/`:

| File | Description |
|------|-------------|
| `ida-pro_93_x64linux.run` | IDA Pro 9.3 Linux installer |
| `keygen.py` | License key generator |
| `*.hexlic` | IDA license file |

> Typically `preprocessor/assets` is a symlink to `../idapro-docker/assets`.

---

## Preprocessing Pipeline

### Entry Point: `preprocess.py`

```bash
docker run --rm \
    -v /path/to/binaries:/data/input:ro \
    -v /path/to/output:/data/output \
    patchpoc-preprocessor \
    --vuln /data/input/vuln_binary \
    --patched /data/input/patched_binary
```

### Pipeline Steps

#### Step 1: IDA Headless Analysis (Sequential)

Both binaries are analyzed by IDA Pro in headless mode:

```python
vuln_idb = run_ida_headless(vuln_binary, output_dir / "vuln")
patched_idb = run_ida_headless(patched_binary, output_dir / "patched")
```

This creates `.i64` IDA database files with full auto-analysis (function detection, cross-references, type propagation).

**Module:** `preprocessor/pipeline/ida_analysis.py`

**Key details:**
- Uses `ida-domain` Python API
- Sets `TVHEADLESS=1` for headless operation
- Extracts architecture, bitness, and function count

#### Step 2: Parallel Branches (ThreadPoolExecutor)

Two branches execute concurrently:

```python
with ThreadPoolExecutor(max_workers=2) as executor:
    future_a = executor.submit(diffing_branch, vuln_binary, patched_binary, output_dir)
    future_b = executor.submit(codeql_branch, vuln_binary, patched_binary, output_dir)
```

##### Branch A: BinExport + BinDiff

1. **BinExport** — Generate `.BinExport` files for both binaries
   - Module: `preprocessor/pipeline/binexport.py`
   - Uses `python-binexport` library
   - Output: `output/vuln/vuln.BinExport`, `output/patched/patched.BinExport`

2. **BinDiff** — Compare the two BinExport files
   - Module: `preprocessor/pipeline/bindiff.py`
   - Uses `python-bindiff` library
   - Output: `output/diff.BinDiff`

##### Branch B: TRAP + CodeQL

1. **TRAP Extraction** — Generate TRAP files for CodeQL consumption
   - Module: `preprocessor/pipeline/trap_extractor.py`
   - Uses 10 specialized extractors (see [Extractors](#extractors))
   - Output: TRAP files in temporary directory

2. **CodeQL Database** — Build queryable databases
   - Module: `preprocessor/pipeline/codeql_builder.py`
   - Calls `codeql database create` with custom binary extractor
   - Output: `output/vuln/codeql-db/`, `output/patched/codeql-db/`

---

## Output Structure

```
/data/output/
├── vuln/
│   ├── vuln.BinExport          # BinExport for vulnerable binary
│   └── codeql-db/              # Queryable CodeQL database
│       ├── db-binary/
│       ├── src.zip
│       └── ...
├── patched/
│   ├── patched.BinExport       # BinExport for patched binary
│   └── codeql-db/              # Queryable CodeQL database
│       ├── db-binary/
│       ├── src.zip
│       └── ...
└── diff.BinDiff                # BinDiff comparison results
```

---

## Extractors

The TRAP extractor uses specialized extractors ported from the `binary2codeql` submodule:

| Extractor | Table | Description |
|-----------|-------|-------------|
| `FunctionExtractor` | `functions` | Function names, addresses, sizes |
| `InstructionExtractor` | `instructions` | Disassembled instructions |
| `BasicBlockExtractor` | `basic_blocks` | Control flow basic blocks |
| `CallGraphExtractor` | `calls` | Function call relationships |
| `StringExtractor` | `strings` | String literal references |
| `NameExtractor` | `names` | Symbol names |
| `MetadataExtractor` | `metadata` | Binary metadata |
| `MicrocodeExtractor` | `microcode` | IDA microcode IR |
| `DecompiledCodeExtractor` | `decompiled` | Hex-Rays decompiled C code |
| `SegmentExtractor` | `segments` | Binary segments/sections |

Each extractor inherits from `BaseExtractor` and implements:
```python
class BaseExtractor:
    def extract(self, binary_path: Path) -> list[dict]
```

The extracted data is written as TRAP files using `TrapWriter`, then imported into CodeQL databases.

---

## CodeQL Schema

The CodeQL database uses a custom schema defined in `schemas/binary.dbscheme`. The QL class library at `ql/Binary.qll` provides object-oriented access to the data.

Example CodeQL query:
```ql
import Binary

from Function f
where f.getName() = "vulnerable_func"
select f.getDecompiledCode()
```

---

## Pipeline Modules Reference

### `ida_analysis.py`

```python
def run_ida_headless(binary_path: Path, output_dir: Path) -> Path:
    """Run IDA Pro headless analysis. Returns path to .i64 database."""
```

### `binexport.py`

```python
def generate_binexport(binary_path: Path, output_path: Path) -> Path:
    """Generate BinExport file. Returns output path."""
```

### `bindiff.py`

```python
def run_bindiff(primary_export: Path, secondary_export: Path, output_path: Path) -> Path:
    """Run BinDiff comparison. Returns output path."""
```

### `trap_extractor.py`

```python
def extract_trap(binary_path: Path, output_dir: Path, source_archive_dir: Path) -> Path:
    """Extract TRAP files for CodeQL. Returns output directory."""
```

### `codeql_builder.py`

```python
def build_codeql_database(
    binary_path: Path,
    output_db_path: Path,
    codeql_binary_path: str | None = None,
) -> Path:
    """Build CodeQL database from binary. Returns database path."""
```

---

## Benchmarking

The preprocessing script logs timestamps for each phase:

```
[2024-01-15 10:30:00] Starting preprocessing...
[2024-01-15 10:30:00] IDA analysis (vuln): starting
[2024-01-15 10:30:42] IDA analysis (vuln): complete (42.3s)
[2024-01-15 10:30:42] IDA analysis (patched): starting
[2024-01-15 10:31:20] IDA analysis (patched): complete (38.1s)
[2024-01-15 10:31:20] Starting parallel branches...
[2024-01-15 10:31:39] Branch A (BinDiff): complete (18.7s)
[2024-01-15 10:31:51] Branch B (CodeQL): complete (31.2s)
[2024-01-15 10:31:51] Preprocessing complete (111.3s total)
```
