# Installation & Setup Guide

## Prerequisites

| Requirement | Version | Purpose |
|------------|---------|---------|
| Python | ≥ 3.12 (`requires-python`); local dev pins 3.13 via `.python-version` | Runtime |
| Docker | ≥ 24.0 | Preprocessing container |
| Docker Compose | ≥ 2.0 | Service orchestration |
| IDA | 9.4 Classroom Free, or IDA Pro 9.4 | Binary analysis (inside Docker) |
| uv | Latest | Python package manager |
| Bun | 1.3.x (`@types/bun` pins 1.3.9; not enforced at runtime) | OpenTUI runtime, dependency manager, and frontend build |

Black, Ruff, and mypy all target `py312`, so 3.12 is the supported floor. The
preprocessing image builds on `python:3.13-slim` independently of the host
interpreter.

## Quick Start

### 1. Clone the Repository

```bash
git clone https://github.com/your-org/vdentify.git
cd vdentify
```

### 2. Install Python Dependencies

```bash
# Using uv (recommended)
make install

# Or manually with uv
uv pip install -e .

# Development dependencies
make dev-install
# or: uv pip install -e ".[dev]"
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
VDENTIFY_LLM_MODEL=deepseek-v4-pro
VDENTIFY_LLM_BASE_URL=https://opencode.ai/zen/go/v1
VDENTIFY_LLM_API_KEY=replace-with-your-key
```

### 5. Set Up IDA Assets

The Docker preprocessing container installs IDA during the build, so
`preprocessor/assets/` must hold the Linux installer and the licence that goes
with it:

- `ida-classroom-free_94_x64linux.run` - the Linux installer, under the name it
  was downloaded under: `hcli` reads the product and version out of the
  filename, and rejects a renamed installer
- `idapro.hexlic` - the licence downloaded from your Hex-Rays portal, renamed
  to exactly this name because that is the name IDA looks for

The licence needs the Hex-Rays decompiler add-ons (`HEXCX86`, `HEXCX64`,
`HEXCARM`, `HEXCARM64` on a Classroom Free licence): pseudocode extraction fails
without them. IDA Classroom Free carries them and is enough for the pipeline.

> **Note:** `preprocessor/assets` is gitignored, so the installer and the
> licence stay out of the repository. The build installs IDA unattended, and the
> licence is baked into the image rather than mounted from the host at run time.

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

Dependencies are declared in `pyproject.toml`. Core dependencies, installed by
`make install` / `uv pip install -e .`:

```toml
crewai[anthropic,google-genai,litellm]>=0.108.0
crewai-tools[mcp]>=0.38.0
fastmcp>=2.0.0
openai>=1.68.0
pydantic>=2.9.0
rich>=13.9.0
python-dotenv>=1.0.0
httpx>=0.28.0
mcp>=1.26.0
pyelftools>=0.31
PyYAML>=6.0
```

Optional extras:

| Extra | Contents | Purpose |
|-------|----------|---------|
| `dev` | `pytest`, `pytest-asyncio`, `pytest-cov`, `black`, `ruff`, `mypy` | Test and lint toolchain; installed by `make dev-install` |
| `mcp-servers` | `lief`, `python-binexport==0.4.0`, `python-bindiff==0.3.1`, `starlette` | Running the Diff/BinQL MCP servers outside Docker |
| `all` | `python-binexport==0.4.0`, `python-bindiff==0.3.1` | BinDiff/BinExport bindings only |

BinDiff and BinExport are **not** core dependencies; the CLI reaches them over MCP.
Install `.[mcp-servers]` only if you run the servers as host processes rather than
containers.

### Docker Images

Three Docker images are used:

| Image | Dockerfile | Purpose | Size |
|-------|-----------|---------|------|
| `vdentify-preprocessor` | `preprocessor/Dockerfile` | IDA + BinDiff + CodeQL preprocessing | ~4 GB |
| `vdentify-diff-server` | `mcp_servers/diff/Dockerfile` | BinDiff query MCP server | ~200 MB |
| `vdentify-binql-server` | `mcp_servers/binql/Dockerfile` | CodeQL query MCP server | ~1 GB |

#### Preprocessor Image (Multi-Stage Build)

```
Stage 1: base              → python:3.13-slim + system deps
Stage 2: ida-installer     → IDA 9.4 unattended install via hcli from preprocessor/assets
Stage 3: bindiff-installer → BinDiff 8 CLI (.deb)
Stage 4: codeql-installer  → CodeQL CLI v2.25.0 (alpine)
Stage 5: final             → Combines all tools + pipeline code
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

Only three settings are required, and startup fails without them:

```dotenv
VDENTIFY_LLM_MODEL=deepseek-v4-pro
VDENTIFY_LLM_BASE_URL=https://opencode.ai/zen/go/v1
VDENTIFY_LLM_API_KEY=replace-with-your-key
```

Every other variable is optional. [configuration.md](configuration.md) is the single
source of truth for the full list, defaults, and constraints; `.env.example` mirrors it.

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
Install core dependencies: `uv pip install -e .`

CrewAI is a core dependency, not optional. Agent factories import `crewai` lazily inside
their functions, but `vdentify/config/compatible_llm.py` imports it at module scope, so
only `vdentify.schemas.models` imports cleanly without it. Running the test suite requires
the core dependencies installed.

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
