# PatchPOC - Multi-Agent Binary Patch Analyzer

AI-powered multi-agent binary patch analysis for vulnerability discovery using CrewAI and Model Context Protocol (MCP).

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![CrewAI](https://img.shields.io/badge/CrewAI-Multi--Agent-purple.svg)](https://crewai.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Overview

Automated analysis of binary patches to identify security vulnerabilities using a multi-agent AI pipeline. The system analyzes two ELF x86_64 binaries (vulnerable and patched versions) to localize exploitable vulnerabilities in the unpatched binary.

### Features

- **Multi-agent architecture** — 5 specialized CrewAI agents with sequential task flow
- **Docker-based preprocessing** — IDA + BinExport + BinDiff + TRAP + CodeQL in a container
- **MCP integration** — query-only servers for BinDiff and CodeQL results
- **Multi-LLM support** — OpenAI, Google Gemini, Anthropic Claude, DeepSeek
- **Structured outputs** — Pydantic models for validated vulnerability reports
- **Per-agent model selection** — different agents can use different LLMs

## Architecture

```
INPUT: V_vuln + V_patched (ELF x86_64 binaries)
          │
          ▼
┌─────────────────────────────────────────────┐
│       Docker Container — Preprocessing       │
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
│       CrewAI — Multi-Agent Crew              │
│  ① Diff Check → ② CodeQL Query →            │
│  ③ Code Analysis → ④ Vuln Analysis →         │
│  ⑤ Report Writer                             │
└─────────────────────────────────────────────┘
        ▼
  Vulnerability Report (Pydantic structured output)
```

### Project Structure

```
patchpoc/
├── docker/                    # Preprocessing container
│   ├── Dockerfile
│   ├── app/
│   │   ├── scripts/preprocess.py
│   │   ├── pipeline/          # IDA, BinExport, BinDiff, TRAP, CodeQL
│   │   └── extractor/         # Binary extractors (from binary2codeql)
├── mcp_servers/               # Query-only MCP servers
│   ├── diff_server.py         # BinDiff results
│   ├── binql_server.py        # CodeQL databases
│   └── cve_crawler_server.py  # CVE lookup
├── agents/                    # CrewAI agents & tasks
│   ├── agents.py              # 5 agent definitions
│   ├── tasks.py               # 5 task definitions
│   └── crew.py                # Crew assembly
├── schemas/
│   ├── models.py              # Pydantic output models
│   └── binary.dbscheme        # CodeQL schema
├── ql/
│   └── Binary.qll             # QL class library
├── config/
│   └── llm_config.py          # Multi-backend LLM config
├── src/patchpoc/              # Legacy CLI (preserved)
├── main.py                    # Main entry point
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
python main.py --vuln ./bins/vulnerable --patched ./bins/patched

# With JSON output
python main.py --vuln ./bins/vulnerable --patched ./bins/patched --output-json report.json

# Analyze more candidate functions
python main.py --vuln ./bins/vulnerable --patched ./bins/patched --count 20
```

#### Skip Preprocessing (use pre-computed outputs)

```bash
python main.py --vuln ./bins/vulnerable --patched ./bins/patched \
  --skip-preprocessing --output ./precomputed/
```

#### Using Make

```bash
make run VULN=./bins/vulnerable PATCHED=./bins/patched
make preprocess VULN=./bins/vulnerable PATCHED=./bins/patched
make analyze OUTPUT=./output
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

| Agent | Role | Tools | Output |
|-------|------|-------|--------|
| ① Diff Check | Binary Diff Specialist | Diff MCP | `DiffCheckResult` |
| ② CodeQL Query | CodeQL Query Specialist | BinQL MCP | `CodeQLQueryResult` |
| ③ Code Analysis | Code Analysis Expert | None (reasoning) | `CodeAnalysisResult` |
| ④ Vuln Analysis | Vulnerability Classifier | CVE Crawler MCP | `VulnAnalysisResult` |
| ⑤ Report Writer | Security Report Writer | None (synthesis) | `VulnerabilityReport` |

## LLM Configuration

Set your preferred provider via environment or config:

```bash
# Environment variables
export PATCHPOC_LLM_PROVIDER=openai
export PATCHPOC_LLM_MODEL=gpt-4o
export OPENAI_API_KEY=sk-...

# Or in config.yml with per-agent overrides:
agent_models:
  diff_check: gpt-4o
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

- **CrewAI** — Multi-agent orchestration
- **FastMCP** — Model Context Protocol servers
- **Pydantic** — Structured output schemas
- **IDA Pro** — Binary disassembly/decompilation
- **BinDiff** — Binary diffing
- **CodeQL** — Semantic code analysis
- **Docker** — Preprocessing containerization
- **Python 3.12+** — Core runtime

## License

MIT License
