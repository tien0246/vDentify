# PatchPOC - Multi-Agent Binary Patch Analyzer

AI-powered multi-agent binary patch analysis for vulnerability discovery using CrewAI and Model Context Protocol (MCP).

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![CrewAI](https://img.shields.io/badge/CrewAI-Multi--Agent-purple.svg)](https://crewai.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Overview

Automated analysis of binary patches to identify security vulnerabilities using a multi-agent AI pipeline. The system analyzes two ELF x86_64 binaries (vulnerable and patched versions) to localize exploitable vulnerabilities in the unpatched binary.

### Features

- **Multi-agent architecture** - 4 specialized CrewAI agents with sequential task flow
- **Deterministic candidate selection** - BinDiff analysis runs without LLM in preprocessing
- **Docker-based preprocessing** - IDA + BinExport + BinDiff + TRAP + CodeQL in a container
- **MCP integration** - query-only servers for BinDiff and CodeQL results
- **Multi-LLM support** - OpenAI, Google Gemini, Anthropic Claude, DeepSeek
- **Structured outputs** - Pydantic models for validated vulnerability reports
- **Per-agent model selection** - different agents can use different LLMs

## Architecture

```
INPUT: V_vuln + V_patched (ELF x86_64 binaries)
          │
          ▼
┌─────────────────────────────────────────────┐
│       Docker Container - Preprocessing       │
│                                              │
│   IDA Headless Analysis (both binaries)      │
│          │                                   │
│    ┌─────┴─────┐                             │
│    ▼           ▼          (parallel)         │
│  Branch A    Branch B                        │
│  BinExport   TRAP Extraction                 │
│    → BinDiff   → CodeQL DB Construction      │
└─────┬──────────┬────────────────────────────┘
      │          │
      ▼          ▼
┌─────────────────────────────────────────────┐
│       MCP Servers (Tool Layer)               │
│  Diff MCP    BinQL MCP    CVE Crawler MCP    │
└─────┬──────────┬──────────┬─────────────────┘
      ▼          ▼          ▼
┌─────────────────────────────────────────────┐
│       CrewAI - Multi-Agent Crew              │
│  [BinDiff candidates (deterministic)] →     │
│  ① CodeQL Query → ② Code Analysis →         │
│  ③ Vuln Analysis → ④ Report Writer           │
└─────────────────────────────────────────────┘
        ▼
  Vulnerability Report (Pydantic structured output)
```

### Project Structure

```
patchpoc/
├── preprocessor/              # Preprocessing container
│   ├── Dockerfile             # Build context: repo root
│   ├── scripts/preprocess.py
│   ├── pipeline/              # IDA, BinExport, BinDiff, TRAP, CodeQL
│   ├── extractor/             # Binary extractors (from binary2codeql)
│   └── codeql-pack/binary/    # CodeQL extractor pack
├── mcp_servers/               # Query-only MCP servers (each with own Dockerfile)
│   ├── diff/server.py         # BinDiff results (:8891)
│   ├── binql/server.py        # CodeQL databases (:8892)
│   └── cve/server.py          # CVE intelligence (:8893)
├── src/patchpoc/              # Main Python package (installed via uv/pip)
│   ├── cli.py                 # CLI entry point
│   ├── agents/                # 4 CrewAI agent definitions
│   ├── agents/tasks/          # 4 task definitions
│   ├── agents/crew.py         # Crew assembly
│   ├── schemas/models.py      # Pydantic output models
│   └── config/llm_config.py   # Multi-backend LLM config
├── schemas/                   # Shared schemas (single source of truth)
│   └── binary.dbscheme        # CodeQL database schema
├── ql/
│   └── Binary.qll             # QL class library
├── tests/                     # Test suite
├── docs/                      # Documentation
├── pyproject.toml
└── docker-compose.yml
```

## Quick Start

### Prerequisites

- Python 3.12+
- Docker (for preprocessing)
- IDA Pro license (for binary analysis)
- API key for at least one LLM provider

### Installation

```bash
git clone https://github.com/anhhung04/patchpoc.git
cd patchpoc
git submodule update --init --recursive

# Install dependencies
pip install -e .

# Configure
cp config.example.yml ~/.patchpoc/config.yml
# Edit config with your API keys and preferences
```

### Usage

#### Full Pipeline

```bash
# Run complete analysis: preprocessing + multi-agent analysis
patchpoc --vuln ./bins/vulnerable --patched ./bins/patched --cve CVE-2024-1234

# With JSON output
patchpoc --vuln ./bins/vulnerable --patched ./bins/patched --cve CVE-2024-1234 --output-json report.json

# Analyze more candidate functions
patchpoc --vuln ./bins/vulnerable --patched ./bins/patched --cve CVE-2024-1234 --count 20
```

#### Skip Preprocessing (use pre-computed outputs)

```bash
patchpoc --vuln ./bins/vulnerable --patched ./bins/patched --cve CVE-2024-1234 \
  --skip-preprocessing --output ./precomputed/
```

#### Using Make

```bash
make run VULN=./bins/vulnerable PATCHED=./bins/patched CVE=CVE-2024-1234
make preprocess VULN=./bins/vulnerable PATCHED=./bins/patched
make analyze OUTPUT=./output CVE=CVE-2024-1234
```

#### Docker Services

```bash
# Build preprocessing image
make docker-build-preprocessor

# Start MCP servers
make docker-up

# View logs
make docker-logs
```

## Multi-Agent Pipeline

BinDiff candidate selection runs deterministically in the CLI before the agent crew starts (no LLM involved). The result is injected as context into the first agent.

| Agent | Role | Tools | Output |
|-------|------|-------|--------|
| ① CodeQL Query | CodeQL Query Specialist | BinQL MCP | `CodeQLQueryResult` |
| ② Code Analysis | Code Analysis Expert | None (reasoning) | `CodeAnalysisResult` |
| ③ Vuln Analysis | Vulnerability Classifier | CVE Crawler MCP | `VulnAnalysisResult` |
| ④ Report Writer | Security Report Writer | None (synthesis) | `VulnerabilityReport` |

## LLM Configuration

Set your preferred provider via environment or config:

```bash
# Environment variables
export PATCHPOC_LLM_PROVIDER=openai
export PATCHPOC_LLM_MODEL=gpt-4o
export OPENAI_API_KEY=sk-...

# Or in config.yml with per-agent overrides:
agent_models:
  code_analysis: anthropic/claude-sonnet-4-20250514
  vuln_analysis: anthropic/claude-sonnet-4-20250514
```

## Vulnerability Detection

Detects and classifies:
- Buffer Overflow (CWE-120, CWE-121, CWE-122)
- Use-After-Free (CWE-416)
- Integer Overflow (CWE-190)
- Null Pointer Dereference (CWE-476)
- Out-of-Bounds Read/Write (CWE-125, CWE-787)
- Format String (CWE-134)
- Double Free (CWE-415)
- Race Condition (CWE-362)
- And other CWE classifications

Each finding includes function name, CWE ID, root cause, CVSS estimate, exploitability assessment, and attack vectors.

## Development

```bash
make dev-install
make test
make lint
make format
```

## Tech Stack

- **CrewAI** - Multi-agent orchestration
- **FastMCP** - Model Context Protocol servers
- **Pydantic** - Structured output schemas
- **IDA Pro** - Binary disassembly/decompilation
- **BinDiff** - Binary diffing
- **CodeQL** - Semantic code analysis
- **Docker** - Preprocessing containerization
- **Python 3.12+** - Core runtime

## License

MIT License
