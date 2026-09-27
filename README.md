# vDentify

vDentify compares two builds of a binary, the one before a change and the one
after it, and reports which vulnerability the change removed: the function, the
CWE, and the evidence behind it.

Heavy binary analysis (IDA, BinExport, BinDiff, CodeQL) runs once in a Docker
container. Candidate selection and evidence collection are deterministic. Each
candidate function is then investigated and classified by an LLM in its own
context, and every finding in the final report must trace back to evidence from
the binary.

- Input: two stripped or unstripped ELF or PE x86-64 binaries.
- Output: a `VulnerabilityReport` (Rich console view and optional JSON).
- Frontends: `vdentify` (CLI) and `vdentify-tui` (interactive OpenTUI dashboard).

```mermaid
flowchart LR
    B[/"before binary"/] --> P["Preprocessing<br/>IDA, BinDiff, CodeQL"]
    A[/"after binary"/] --> P
    P --> S["Candidate selection<br/>and evidence"]
    S --> L["Per-candidate LLM<br/>investigation and classification"]
    L --> R[["VulnerabilityReport"]]
```

![vDentify TUI](docs/screenshots/dark.png)

## Quick start

Requirements: Python 3.12+, [uv](https://docs.astral.sh/uv/), Docker, an IDA 9.4
installer and licence (for the preprocessing image), and Bun 1.3+ for the TUI.

```bash
git clone https://github.com/tien0246/vDentify.git
cd vDentify
make dev-install
cp .env.example .env              # set VDENTIFY_LLM_MODEL, _BASE_URL, _API_KEY
make docker-build-all             # needs preprocessor/assets/ (see docs/setup.md)

vdentify --before ./bin/before --after ./bin/after --start-servers
```

`--vuln` and `--patched` are accepted as aliases of `--before` and `--after`.

## Documentation

| Topic | File |
|---|---|
| How the pipeline works | [docs/architecture.md](docs/architecture.md) |
| Installation and Docker images | [docs/setup.md](docs/setup.md) |
| `.env` settings | [docs/configuration.md](docs/configuration.md) |
| CLI, TUI, outputs, human review | [docs/usage.md](docs/usage.md) |
| Preprocessing container and FLIRT signatures | [docs/preprocessing.md](docs/preprocessing.md) |
| Diff and BinQL MCP tools | [docs/mcp-servers.md](docs/mcp-servers.md) |
| AIxCC benchmark | [docs/benchmark.md](docs/benchmark.md) |
| Tests, checks, repository rules | [docs/development.md](docs/development.md) |

## License

MIT
