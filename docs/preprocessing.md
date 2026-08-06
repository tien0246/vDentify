# Docker Preprocessing

The preprocessing phase runs all computationally heavy binary analysis inside a Docker container. This must complete before any agent starts.

## Overview

`preprocess.py` runs the memory-intensive stages **sequentially**, so a case has
one dominant memory consumer at a time:

```
[Step 1/4]  before binary → isolated ida-domain session → TRAP + BinExport
[Step 2/4]  after binary  → isolated ida-domain session → TRAP + BinExport
[Step 3/4]  both BinExport files → BinDiff → diff.BinDiff
[Step 4/4]  both TRAP roots → one shared multi-binary CodeQL database
```

## Dockerfile Architecture

The preprocessor uses a **5-stage multi-stage build** to minimize the final image size:

| Stage | Base | Purpose |
|-------|------|---------|
| `base` | `python:3.13-slim` | System dependencies |
| `ida-installer` | `base` | IDA Pro 9.3 installation |
| `bindiff-installer` | `base` | BinDiff installation |
| `codeql-installer` | `alpine` | CodeQL CLI v2.25.0 download |
| `final` | `base` | Combines IDA + BinDiff + CodeQL + Python pipeline |

> **Platform constraint:** `--platform=linux/amd64` - IDA Pro does not support ARM64 Linux.

### Build

```bash
# Requires preprocessor/assets/ to contain IDA installer files
make docker-build-preprocessor

# Or directly:
docker build --platform linux/amd64 \
    -t vdentify-preprocessor -f preprocessor/Dockerfile .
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
    vdentify-preprocessor \
    --before /data/input/before_binary \
    --after /data/input/after_binary
```

`PreprocessingArtifacts.is_complete` decides whether a later run may reuse these
artifacts, so it judges them by the last thing each stage writes rather than the first.
A CodeQL database needs `db-binary/binary.dbscheme.stats` — produced by step 4/4,
`codeql dataset measure`, and required to compile any query — and `diff.BinDiff` must be
non-empty. Checking only for the dbscheme let a build that stopped after `finalize` pass
as complete: preprocessing was skipped as cached and the first query failed with
`NoSuchFileException` on the stats file, which reads as an analysis fault rather than the
truncated build it is.

The container runs as root so IDA and CodeQL can write freely, but `/data/output` is a
bind mount belonging to the invoking user. Before returning — on failure as well as
success — `_hand_back_ownership` gives every produced artifact to whoever owns that
mount. An artifact left owned by root is one the caller cannot remove, because deleting a
file needs write permission on its *parent*: a root-owned subtree survives the caller's
rebuild while the files directly under the mount do not, leaving the output neither old
nor new. The owner is read from the mount itself, so no account is assumed.

### Pipeline Steps

#### Steps 1/4 and 2/4: Isolated ida-domain Extraction

The before binary is extracted first, then the after binary. Each binary is
opened once through `ida-domain`; the same database session produces both TRAP
data and BinExport2 data:

**Module:** `preprocessor/pipeline/trap_extractor.py`

**Key details:**
- Uses `ida-domain` Python API
- Runs each isolated database lifecycle in its own subprocess, one after the
  other, so the two decompiler heaps never overlap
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

Local variables are written in the decompiler's own numbering, which orders arguments and
locals together. That number is not a parameter position: on one Redis build 2105 of the
11334 functions carrying arguments had a local-variable order that differed from their
signature order, and the two are always permutations of each other, so a count of
arguments cannot detect the disagreement. `function_arguments` therefore carries the
position from the function signature, matched to a local variable by the storage the
parameter arrives in — see `preprocessor/extractor/argument_positions.py`. A storage
identity two parameters share resolves to neither, and a scattered or custom location
resolves to nothing; either way the variable gets no `function_arguments` tuple and the
function gets a `function_arguments` status row naming it, so a query asking for a
position finds none rather than a wrong one.

Each session traverses microcode once. It stores a status, digest, block CFG,
top-level instructions, call/jump evidence, and the complete recursive operand and
sub-instruction tree for every successfully lifted function.

`list_local_def_use_edges()` and `check_local_microcode_def_use()` consume those operand
trees. Both return typed, same-block microcode def-use edges with instruction and storage
provenance: the first lists every edge in a function so a caller can find an endpoint pair
that exists, and the second confirms one such pair. A function from a legacy scoped
database may return `unsupported`; failed or missing microcode returns `unavailable`.
Neither state is interpreted as evidence that no value flow exists, and neither tool
substitutes pseudocode or call adjacency.

#### Step 3/4: BinDiff

BinDiff runs only after both extractions have fully finished, over the two
BinExport files they published.

#### Step 4/4: Shared CodeQL Database

All role-specific TRAP roots are then imported into one multi-binary CodeQL
database. Temporary extraction artifacts are removed only after a successful build.

##### BinExport and BinDiff

1. **BinExport** - Generated during steps 1/4 and 2/4 for both binaries
   - Module: `preprocessor/pipeline/binexport.py`
   - Native plugin: `preprocessor/plugins/binexport/binexport12_ida64.so`
   - Output: `output/inputs/before/*.BinExport`, `output/inputs/after/*.BinExport`

2. **BinDiff** - Compare the two BinExport files in step 3/4
   - Module: `preprocessor/pipeline/bindiff.py`
   - Uses `python-bindiff`; its `python-binexport` parser is a required dependency
   - Output: `output/diff.BinDiff`

##### TRAP and CodeQL

1. **TRAP Extraction** - Generated during steps 1/4 and 2/4 for CodeQL consumption
   - Module: `preprocessor/pipeline/trap_extractor.py`
   - Uses 12 specialized extractors (see [Extractors](#extractors))
   - Streams listing and pseudocode output instead of retaining whole files in memory
   - Writes gzip-compressed TRAP files in the temporary work directory

2. **CodeQL Database** - Build one queryable multi-binary dataset in step 4/4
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

The TRAP extractor uses 12 specialized streaming extractors, all registered in
`preprocessor/extractor/binary_extractor.py`:

| Extractor | Table | Description |
|-----------|-------|-------------|
| `ImportExtractor` | `import_symbols` | Imported symbols with module, name, and ordinal |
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

Each extractor inherits from `BaseExtractor`
(`preprocessor/extractor/extractors/base.py`). The base class holds the open
`ida-domain` database, the TRAP writer, the source-file path and the shared
context, and provides identity/label helpers; it does not return rows. Its
`extract()` raises `NotImplementedError`, and every subclass implements
`extract(self)` with no arguments, streaming its tuples through `self.trap`:

```python
class BaseExtractor:
    def __init__(self, db, trap, source_file, context): ...

    def extract(self):
        raise NotImplementedError("Subclasses must implement this method.")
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
def extract_trap_isolated(
    binary_path: Path,
    output_dir: Path,
    source_archive_dir: Path,
    binexport_path: Path,
    comparison_key: str,
    role: str,
    ordinal: int,
    signature_database_root: Path,
) -> Path:
    """Run one ida-domain database lifecycle in a dedicated Python process."""


def extract_trap(
    binary_path: Path,
    output_dir: Path,
    source_archive_dir: Path,
    binexport_path: Path,
    comparison_key: str,
    role: str,
    ordinal: int,
    signature_database_root: Path,
) -> Path:
    """Extract TRAP files from a binary using IDA and the extractor pipeline."""
```

`preprocess.py` calls `extract_trap_isolated`, which runs `extract_trap` in a
dedicated subprocess so the IDA database lifecycle is torn down with the process.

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
[Step 1/4] Extracting before binary through ida-domain...
[Step 1/4] Before extraction complete (42.30s)
[Step 2/4] Extracting after binary through ida-domain...
[Step 2/4] After extraction complete (41.80s)
[Step 3/4] Running BinDiff...
[Step 3/4] BinDiff complete (18.70s)
[Step 4/4] Building shared CodeQL database...
[Step 4/4] CodeQL build complete (31.20s)
Preprocessing complete in 134.00s
Output directory: /data/output
```
