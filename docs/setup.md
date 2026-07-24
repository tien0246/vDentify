# Installation & Setup Guide

## Prerequisites

| Requirement | Version | Purpose |
|------------|---------|---------|
| Python | ≥ 3.12 | Runtime |
| Docker | ≥ 24.0 | Preprocessing container |
| Docker Compose | ≥ 2.0 | Service orchestration |
| IDA Pro | 9.3+ | Binary analysis (inside Docker) |
| uv | Latest | Python package manager |
| Bun | ≥ 1.3.0 | OpenTUI runtime, dependency manager, and frontend build |

## Quick Start

### 1. Clone the Repository

```bash
git clone https://github.com/your-org/patchpoc.git
cd patchpoc
```

### 2. Install Python Dependencies

```bash
# Using uv (recommended)
make install

# Or manually with uv
uv pip install -e .

# Development dependencies
make dev-install
# or: uv pip install -e ".[dev,all]"
```

### 3. Install OpenTUI Dependencies

Install Bun using the instructions for your platform at
[bun.sh](https://bun.sh/docs/installation), then install the pinned frontend dependencies:

```bash
bun --version  # must be 1.3.0 or newer
make tui-install
```

OpenTUI Core, OpenTUI Solid, and OpenTUI Keymap are pinned to the same release family.
The Solid binding pins its compatible SolidJS version. The frontend first copies selected
text through OSC 52; `clipboardy` provides the native fallback. Clipboardy bundles its
Linux `xsel` fallback, so no separate clipboard package is normally required. A terminal
or multiplexer may need OSC 52 clipboard access enabled.

### 4. Configure LLM Backend

Copy the example environment file and edit it:

```bash
cp .env.example .env
```

Set the required model connection in `.env`:

```dotenv
PATCHPOC_LLM_MODEL=deepseek-v4-pro
PATCHPOC_LLM_BASE_URL=https://opencode.ai/zen/go/v1
PATCHPOC_LLM_API_KEY=replace-with-your-key
```

### 5. Set Up IDA Pro Assets

The Docker preprocessing container requires IDA Pro installation files:

```bash
# Link to your idapro-docker assets directory
ln -s /path/to/idapro-docker/assets preprocessor/assets
```

The `preprocessor/assets/` directory must contain:
- `ida-pro_93_x64linux.run` - IDA Pro 9.3 Linux installer
- `keygen.py` - License key generator

> **Note:** The `preprocessor/assets` symlink is gitignored. The image runs
> `keygen.py` during build and does not mount or copy a host license file.

### 6. Build Docker Images

Verify the repository-owned signature database before building:

```bash
uv run python -m tools.signatures.catalog verify
```

```bash
# Build the preprocessing container (includes IDA Pro)
make docker-build-preprocessor

# Build MCP server images (per-server)
make docker-build-diff
make docker-build-binql

# Or build all
docker compose build
```

### 7. Verify Installation

```bash
# Run tests
make test

# Check formatting, types, and tests
make check

# Include frontend type checking and tests
make check-all

# Verify the portable Bun bundle
make tui-build
```

---

## Detailed Setup

### Python Environment

The project uses `pyproject.toml` for dependency management:

```toml
# Core dependencies (installed with pip install -e .)
crewai >= 0.108.0
fastmcp >= 2.0.0
pydantic >= 2.9.0
python-binexport
python-bindiff
httpx
rich
PyYAML
typer

# Development dependencies (pip install -e ".[dev]")
pytest
black
ruff
mypy
```

### Docker Images

Three Docker images are used:

| Image | Dockerfile | Purpose | Size |
|-------|-----------|---------|------|
| `patchpoc-preprocessor` | `preprocessor/Dockerfile` | IDA + BinDiff + CodeQL preprocessing | ~4 GB |
| `patchpoc-diff-server` | `mcp_servers/diff/Dockerfile` | BinDiff query MCP server | ~200 MB |
| `patchpoc-binql-server` | `mcp_servers/binql/Dockerfile` | CodeQL query MCP server | ~1 GB |

#### Preprocessor Image (Multi-Stage Build)

```
Stage 1: base           → Python 3.13-slim + system deps
Stage 2: hcli-installer → Hex-Rays CLI tool
Stage 3: ida-installer  → IDA Pro 9.3 via hcli
Stage 4: codeql-inst    → CodeQL CLI v2.25.0
Stage 5: final          → Combines all tools + pipeline code
```

> **Platform:** The preprocessor image is locked to `linux/amd64` because IDA Pro does not support ARM64 Linux.

### CodeQL Setup

CodeQL is installed inside the Docker container automatically. The custom binary analysis schema (`binary.dbscheme`) and QL library (`Binary.qll`) are included in the repository.

If you need to run CodeQL queries outside Docker:

```bash
# Install CodeQL CLI
wget https://github.com/github/codeql-cli-binaries/releases/download/v2.25.0/codeql-linux64.zip
unzip codeql-linux64.zip
export PATH="$PWD/codeql:$PATH"
```

### MCP Server Configuration

MCP servers can be run as Docker containers or standalone Python processes:

**Docker (recommended):**
```bash
docker compose up diff-server binql-server
```

**Standalone:**
```bash
python mcp_servers/diff/server.py      # Port 8891
python mcp_servers/binql/server.py     # Port 8892
```

---

## `.env` Settings

| Variable | Default | Description |
|----------|---------|-------------|
| `PATCHPOC_LLM_MODEL` | required | Model name; optional `provider/` prefix |
| `PATCHPOC_LLM_BASE_URL` | required | OpenAI-compatible API endpoint |
| `PATCHPOC_LLM_API_KEY` | required | API credential |
| `PATCHPOC_GITHUB_TOKEN` | empty | Optional GitHub API credential |
| `PATCHPOC_MCP_DIFF_SERVER_URL` | `http://localhost:8891` | Diff MCP endpoint |
| `PATCHPOC_MCP_BINQL_SERVER_URL` | `http://localhost:8892` | BinQL MCP endpoint |

`CODEQL_BINARY_PATH`, `PORT`, `HOST`, and `TVHEADLESS` are internal container
settings managed by the Docker images and Compose file.

## Troubleshooting

### Docker Build Fails

**Missing IDA assets:**
```
COPY assets ./ → COPY failed: no source files
```
Ensure `preprocessor/assets/` symlink points to your IDA Pro installer directory.

**Platform error on ARM Mac:**
```
The requested image's platform (linux/amd64) does not match
```
IDA Pro requires x86_64. Use Docker Desktop with Rosetta emulation or a remote x86_64 host.

### Import Errors

**CrewAI not installed:**
```
ImportError: No module named 'crewai'
```
Install core dependencies: `pip install -e .`

All CrewAI imports use lazy loading, so `schemas/`, `config/`, and `tests/` work without CrewAI installed.

### MCP Server Connection

**Server not responding:**
```bash
# Check health endpoint
curl http://localhost:8891/health
curl http://localhost:8892/health
```

**Port conflicts:**
Override ports via environment:
```bash
PORT=9891 python mcp_servers/diff/server.py
```
