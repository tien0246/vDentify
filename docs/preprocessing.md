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
| `codeql-installer` | `alpine` | CodeQL CLI v2.25.0 download |
| `final` | `base` | Combines IDA + CodeQL + Python pipeline |

> **Platform constraint:** `--platform=linux/amd64` - IDA Pro does not support ARM64 Linux.

### Build

```bash
# Requires preprocessor/assets/ to contain IDA installer files
make docker-build-preprocessor

# Or directly:
docker build --platform linux/amd64 \
    -t patchpoc-preprocessor -f preprocessor/Dockerfile .
```

### Required Build Assets

Place in `preprocessor/assets/`:

| File | Description |
|------|-------------|
| `ida-pro_93_x64linux.run` | IDA Pro 9.3 Linux installer |
| `keygen.py` | License key generator |

> Typically `preprocessor/assets` is a symlink to `../idapro-docker/assets`.
> The redistributable BinExport plugin is tracked separately under
> `preprocessor/plugins/binexport/` with its license and build provenance.

---

## Preprocessing Pipeline

### Entry Point: `preprocess.py`

```bash
docker run --rm --platform linux/amd64 \
    -v /path/to/binaries:/data/input:ro \
    -v /path/to/output:/data/output \
    -v "$PWD/third_party/sig-database:/data/flirt-signatures:ro" \
    patchpoc-preprocessor \
    --before /data/input/before_binary \
    --after /data/input/after_binary
```

### Pipeline Steps

#### Step 1: ida-domain Extraction

Each binary is opened once through `ida-domain`; the same database session
produces both TRAP data and BinExport2 data:

**Module:** `preprocessor/pipeline/trap_extractor.py`

**Key details:**
- Uses `ida-domain` Python API
- Runs the two isolated database lifecycles concurrently
- Applies deterministically selected custom FLIRT signatures after standard
  auto-analysis
- Calls the bundled BinExport plugin in the active IDA session
- Generates BinExport and TRAP only after accepted signatures are applied
- Does not invoke `idat` or perform a separate IDA analysis pass

The FLIRT catalog is the required `third_party/sig-database` submodule. Initialize
it with `git submodule update --init --recursive`. The host mounts it read-only;
its content hash participates in the preprocessing cache contract. FLIRT cannot be
disabled and there is no environment or CLI setting for an alternate catalog.

#### Step 2: BinDiff and CodeQL Build

BinDiff and the shared CodeQL database build execute concurrently after extraction.

```python
with ThreadPoolExecutor(max_workers=2) as executor:
    executor.submit(run_bindiff, before_export, after_export, diff_path)
    executor.submit(build_codeql_database, codeql_inputs, codeql_db)
```

##### BinExport and BinDiff

1. **BinExport** - Generated during Step 1 for both binaries
   - Module: `preprocessor/pipeline/binexport.py`
   - Native plugin: `preprocessor/plugins/binexport/binexport12_ida64.so`
   - Output: `output/inputs/before/*.BinExport`, `output/inputs/after/*.BinExport`

2. **BinDiff** - Compare the two BinExport files
   - Module: `preprocessor/pipeline/bindiff.py`
   - Uses `python-bindiff`; its `python-binexport` parser is a required dependency
   - Output: `output/diff.BinDiff`

##### TRAP and CodeQL

1. **TRAP Extraction** - Generated during Step 1 for CodeQL consumption
   - Module: `preprocessor/pipeline/trap_extractor.py`
   - Uses 10 specialized extractors (see [Extractors](#extractors))
   - Streams listing and pseudocode output instead of retaining whole files in memory
   - Writes gzip-compressed TRAP files in the temporary work directory

2. **CodeQL Database** - Build one queryable multi-binary dataset
   - Module: `preprocessor/pipeline/codeql_builder.py`
   - Imports all role-specific TRAP roots in one dataset operation
   - Reads the work-directory TRAP files directly, without copying them into the database
   - Output: `output/codeql-db/`

---

## Output Structure

```
/data/output/
├── inputs/
│   ├── before/
│   │   ├── before.BinExport
│   │   └── source-archive/
│   └── after/
│       ├── after.BinExport
│       └── source-archive/
├── codeql-db/                  # Both inputs, keyed by comparison and role
└── diff.BinDiff
```

---

## Extractors

The TRAP extractor uses specialized extractors ported from the `binary2codeql` submodule:

| Extractor | Table | Description |
|-----------|-------|-------------|
| `FunctionExtractor` | `functions` | Function names, addresses, sizes |
| `FlirtProvenanceExtractor` | `flirt_*` | Applied signatures and per-function name provenance |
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

The extracted data is streamed through `TrapWriter` into compressed TRAP files, then
imported directly into the shared CodeQL database. Extractors retain stable addresses
and IDs between passes rather than every `ida-domain` wrapper object.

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

### `binexport.py`

```python
def generate_binexport(output_path: Path, plugin_path: Path = ...) -> Path:
    """Run the BinExport plugin in the active IDA session."""
```

### `bindiff.py`

```python
def run_bindiff(primary_export: Path, secondary_export: Path, output_path: Path) -> Path:
    """Run BinDiff comparison. Returns output path."""
```

### `trap_extractor.py`

```python
def extract_trap(
    binary_path: Path,
    output_dir: Path,
    source_archive_dir: Path,
    binexport_path: Path,
    comparison_key: str,
    role: str,
    ordinal: int,
) -> Path:
    """Extract BinExport and TRAP artifacts in one IDA session."""
```

### `codeql_builder.py`

```python
def build_codeql_database(
    inputs: Sequence[CodeQLInput],
    output_db_path: Path,
) -> Path:
    """Build one CodeQL database from all comparison inputs."""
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
