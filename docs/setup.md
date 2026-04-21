# Installation & Setup Guide

## Prerequisites

| Requirement | Version | Purpose |
|------------|---------|---------|
| Python | ≥ 3.12 | Runtime |
| Docker | ≥ 24.0 | Preprocessing container |
| Docker Compose | ≥ 2.0 | Service orchestration |
| IDA Pro | 9.3+ | Binary analysis (inside Docker) |
| uv | Latest | Python package manager |

## Quick Start

### 1. Clone the Repository

```bash
git clone --recurse-submodules https://github.com/your-org/patchpoc.git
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

### 3. Configure LLM Backend

Copy the example configuration and edit:

```bash
cp config.example.yml config.yml
```

Edit `config.yml` with your API key and preferred model:

```yaml
llm_provider: openai    # openai | google | anthropic | deepseek
llm_model: gpt-4o
api_key: sk-...          # Or set via environment variable
temperature: 0.1
```

Alternatively, use environment variables:

```bash
export PATCHPOC_LLM_PROVIDER=openai
export PATCHPOC_LLM_MODEL=gpt-4o
export OPENAI_API_KEY=sk-...
```

### 4. Set Up IDA Pro Assets

The Docker preprocessing container requires IDA Pro installation files:

```bash
# Link to your idapro-docker assets directory
ln -s /path/to/idapro-docker/assets preprocessor/assets
```

The `preprocessor/assets/` directory must contain:
- `ida-pro_93_x64linux.run` — IDA Pro 9.3 Linux installer
- `keygen.py` — License key generator
- `*.hexlic` — IDA license file

> **Note:** The `preprocessor/assets` symlink is gitignored. Each developer must create it locally.

### 5. Build Docker Images

```bash
# Build the preprocessing container (includes IDA Pro)
make docker-build-preprocessor

# Build MCP server images (per-server)
make docker-build-diff
make docker-build-binql
make docker-build-cve

# Or build all
docker compose build
```

### 6. Verify Installation

```bash
# Run tests
make test

# Check Python syntax
python -m py_compile main.py
python -m py_compile schemas/models.py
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

Four Docker images are used:

| Image | Dockerfile | Purpose | Size |
|-------|-----------|---------|------|
| `patchpoc-preprocessor` | `preprocessor/Dockerfile` | IDA + BinDiff + CodeQL preprocessing | ~4 GB |
| `patchpoc-diff-server` | `mcp_servers/diff/Dockerfile` | BinDiff query MCP server | ~200 MB |
| `patchpoc-binql-server` | `mcp_servers/binql/Dockerfile` | CodeQL query MCP server | ~1 GB |
| `patchpoc-cve-server` | `mcp_servers/cve/Dockerfile` | CVE lookup MCP server | ~150 MB |

#### Preprocessor Image (Multi-Stage Build)

```
Stage 1: base           → Python 3.13-slim + system deps
Stage 2: hcli-installer → Hex-Rays CLI tool
Stage 3: ida-installer  → IDA Pro 9.3 via hcli
Stage 4: codeql-inst    → CodeQL CLI v2.16.0
Stage 5: final          → Combines all tools + pipeline code
```

> **Platform:** The preprocessor image is locked to `linux/amd64` because IDA Pro does not support ARM64 Linux.

### CodeQL Setup

CodeQL is installed inside the Docker container automatically. The custom binary analysis schema (`binary.dbscheme`) and QL library (`Binary.qll`) are included in the repository.

If you need to run CodeQL queries outside Docker:

```bash
# Install CodeQL CLI
wget https://github.com/github/codeql-cli-binaries/releases/download/v2.16.0/codeql-linux64.zip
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
python mcp_servers/cve/server.py       # Port 8893
```

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PATCHPOC_LLM_PROVIDER` | `openai` | LLM provider name |
| `PATCHPOC_LLM_MODEL` | `gpt-4o` | Model identifier |
| `PATCHPOC_LLM_API_KEY` | — | API key (overrides config file) |
| `OPENAI_API_KEY` | — | OpenAI API key |
| `GOOGLE_API_KEY` | — | Google Gemini API key |
| `ANTHROPIC_API_KEY` | — | Anthropic Claude API key |
| `DEEPSEEK_API_KEY` | — | DeepSeek API key |
| `CODEQL_BINARY_PATH` | — | Path to CodeQL binary |
| `PORT` | varies | MCP server port override |
| `TVHEADLESS` | `1` | IDA headless mode (set in Docker) |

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
