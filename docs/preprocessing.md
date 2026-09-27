# Preprocessing

Preprocessing runs in the `vdentify-preprocessor` Docker image and turns the two
binaries into the artifacts every later stage reads. `vdentify` runs it
automatically unless `--skip-preprocessing` is given.

## Steps

`preprocessor/scripts/preprocess.py` runs four steps one after another, so only
one memory-heavy tool runs at a time:

```mermaid
flowchart LR
    B[/"before"/] --> S1["1. IDA extract<br/>symbols, BinExport, TRAP"]
    A[/"after"/] --> S2["2. IDA extract<br/>symbols, BinExport, TRAP"]
    S1 --> S3["3. BinDiff"]
    S2 --> S3
    S1 --> S4["4. CodeQL import"]
    S2 --> S4
    S3 --> D[("diff.BinDiff")]
    S4 --> Q[("codeql-db/")]
    SIG[("signatures/")] -. "FLIRT" .-> S1
    SIG -. "FLIRT" .-> S2
```

1. Before binary: open it in IDA through `ida_domain`, apply symbols, write a
   BinExport file and TRAP facts.
2. After binary: the same.
3. BinDiff over the two BinExport files, written to `diff.BinDiff`.
4. Import both TRAP roots into one shared CodeQL database, `codeql-db/`.

Output layout:

```text
<output>/
  inputs/before/<name>.BinExport   inputs/before/source-archive/
  inputs/after/<name>.BinExport    inputs/after/source-archive/
  diff.BinDiff
  codeql-db/
  .cache_manifest.json
```

## Symbols

Before the BinExport is written, the extractor names library functions so the
LLM reads `lzma_code` instead of `sub_1A2B0`:

- **FLIRT signatures** from `signatures/` (mounted read-only at
  `/data/signatures`). Only signatures matching the binary's format,
  architecture, and bitness are considered, and one is applied only when it
  matches enough functions without colliding with another signature. See
  `signatures/README.md` for how the catalog is built and verified.
- **PDB symbols** for PE binaries, looked up through IDA's PDB loader and the
  Microsoft public symbol server, cached in the run workspace.

## Caching

`.cache_manifest.json` records the SHA-256 of both binaries, the image ID, the
signature catalog hash, and a fingerprint of the preprocessing code. A later
run with the same inputs reuses the artifacts; any change rebuilds them. Use
`--artifacts-dir` to share one set of artifacts between several runs.

## Docker image

`preprocessor/Dockerfile` is a multi-stage `linux/amd64` build on
`python:3.13-slim`:

| Stage | Adds |
|---|---|
| `ida-installer` | IDA 9.4, installed unattended from `preprocessor/assets/` |
| `bindiff-installer` | BinDiff 8 |
| `codeql-installer` | CodeQL CLI 2.25.0 (checksum-verified) |
| `final` | IDA, BinDiff, CodeQL, the BinExport plugin, and the Python pipeline |

Build it with `make docker-build-preprocessor`. The IDA installer and licence
must be in `preprocessor/assets/` first (see [setup.md](setup.md)).

## Resources

The container memory limit comes from `VDENTIFY_PREPROCESS_MEMORY_MB`. The
CodeQL heap and disk cache are sized from the container limit and free disk,
and can be overridden with `VDENTIFY_CODEQL_RAM_MB` and
`VDENTIFY_CODEQL_DISK_CACHE_MB`.

## Running it alone

```bash
make preprocess VULN=./bin/before PATCHED=./bin/after OUTPUT=./out
# or
vdentify --before ./bin/before --after ./bin/after --output ./out --preprocess-only
```
