# FLIRT Signature Catalog

This directory contains the repository-owned native-library signature catalog.
Every portable `(library family, version, archive)` identity must provide
exactly four independently built targets:

- Linux x86-64, ELF, System V ABI
- Linux ARM64, ELF, System V ABI
- Windows x86-64, PE, Microsoft ABI
- Windows ARM64, PE, Microsoft ABI

System libraries use an explicit `linux` or `windows` target scope and must
provide both x86-64 and ARM64 for that platform. A system runtime is never
relabelled as a different operating-system ABI merely to fill a matrix.

Current families include compression (`brotli`, `bzip2`, `lz4`, `xz`, `zlib`, `zstd`),
cryptography (`bearssl`, `libsodium`, `mbedtls`, `monocypher`, `openssl`),
parsers (`cjson`, `http-parser`, `libyaml`, `lua`, `yyjson`), and runtime or
utility libraries (`libc6`, `libstdc++`, `libtommath`, `mimalloc`, `utf8proc`,
`xxhash`).

Signatures use one canonical layout:

```text
files/<family>/<version>/<platform>/<architecture>/<archive-stem>.sig
```

There are no alternate storage trees. `catalog.json` is the source of truth and
records target metadata, source provenance, build details, archive hashes, and
signature hashes. `releases.json` records the curated release window and exact
source locator for each family. A family tracks the 30 newest published stable
releases available from its authoritative source, or every release when fewer
than 30 exist.

Portable archives are cross-compiled from the recorded upstream source revision
with the catalogued toolchain. System-runtime archives come from the exact
recorded platform package. Each target archive is parsed and signed
independently. FLAIR collision groups are removed in full rather than resolved
by guessing a symbol name.

Validate the complete inventory and target matrix with:

```bash
uv run python -m tools.signatures.catalog verify
```

The verifier requires an exact match with `releases.json`, including every
version, archive, and target. It also rejects stale catalog entries and
untracked `.sig` files. To remove entries that no longer belong to the manifest:

```bash
uv run python -m tools.signatures.catalog prune
```

Use `sync-family` to rebuild an entire curated release window atomically.
`build-matrix` replaces one portable identity, while `build-platform-matrix`
does the same for an operating-system runtime. The commands publish catalog
changes only after every requested target succeeds. Run `--help` for required
source and build provenance fields.
