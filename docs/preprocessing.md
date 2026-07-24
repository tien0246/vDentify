# Docker Preprocessing

The preprocessing phase runs all computationally heavy binary analysis inside a Docker container. This must complete before any agent starts.

## Overview

```
Input Binaries → Parallel IDA Sessions → Full TRAP + BinExport → CodeQL DB
                       │                         │
                       └──── concurrent BinDiff ─┘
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
    -v "$PWD/signatures:/data/signatures:ro" \
    patchpoc-preprocessor \
    --before /data/input/before_binary \
    --after /data/input/after_binary
```

### Pipeline Steps

#### Step 1: Persistent ida-domain Workers

Each binary is opened once through `ida-domain`; the same database session
produces both TRAP data and BinExport2 data:

**Module:** `preprocessor/pipeline/trap_extractor.py`

**Key details:**
- Uses `ida-domain` Python API
- Runs the two isolated database lifecycles concurrently
- Applies deterministically selected custom FLIRT signatures after standard
  auto-analysis
- Enables IDA's PDBIDA provider for exact local PDBs and Microsoft Symbol Server
  downloads through a run-local cache
- Calls the bundled BinExport plugin in the active IDA session
- Publishes each BinExport atomically, then continues baseline TRAP extraction
- Does not invoke `idat` or perform a separate IDA analysis pass

`signatures/` is a repository-owned database with an explicit `catalog.json`, SHA-256
checksums, target tuples, library identity, source revision, license, and build
provenance. The host mounts it read-only and its content hash participates in the
preprocessing cache contract. Selection requires compatible target metadata and
library-family evidence. Exact-version evidence can then disambiguate signatures
within that family; probe/apply mappings are checked before BinExport and TRAP
extraction. FLIRT cannot be disabled or redirected by runtime configuration.
Portable library identities require Linux and Windows signatures for both x86-64
and ARM64. Platform runtimes require both architectures for their declared
operating system; they are never relabelled across incompatible ABIs.

For PE inputs, PDB loading is separate from FLIRT. PDBIDA receives a symbol path of
`srv*<run-cache>*https://msdl.microsoft.com/download/symbols`; IDA validates the
CodeView identity before accepting a local or downloaded PDB.

#### Step 2: Concurrent BinDiff

As soon as both BinExport files are ready, BinDiff runs while the persistent IDA
workers continue extracting the remaining TRAP data.

Each worker then traverses microcode once. It stores a status, digest, block CFG,
top-level instructions, call/jump evidence, and the complete recursive operand and
sub-instruction tree for every successfully lifted function.

`trace_value_flow()` consumes those operand trees. It returns typed,
same-block microcode def-use edges with instruction and storage provenance. A function
from a legacy scoped database may return `unsupported`; failed or missing microcode
returns `unavailable`. Neither state is interpreted as evidence that no value flow
exists, and the tool does not substitute pseudocode or call adjacency.

#### Step 3: Shared CodeQL Database

After both IDA workers finish, all role-specific TRAP roots are imported into one
multi-binary CodeQL database. Temporary extraction artifacts are removed only after
a successful build.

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

2. **CodeQL Database** - Build one queryable multi-binary dataset in Step 3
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

The TRAP extractor uses specialized streaming extractors:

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
| `MicrocodeExtractor` | `function_microcode_summaries`, `microcode_*` | Status/digest, CFG, call/jump evidence, and full operand IR |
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
where f.getName() = "target_function"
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
    signature_database_root: Path,
    ready_marker: Path | None = None,
) -> Path:
    """Extract BinExport and complete TRAP data in one IDA session."""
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
[Step 1/3] Starting parallel ida-domain extraction workers...
[Step 1/3] Both BinExport artifacts are ready
[Step 2/3] Running BinDiff while full extraction continues...
[Step 1/3] IDA extraction complete (42.30s)
[Step 3/3] Building shared CodeQL database...
[Step 3/3] CodeQL build complete (31.20s)
Preprocessing complete in 73.50s
```
