# PatchPOC

> Binary patch diffing and vulnerability analysis with multi-agent AI

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![CrewAI](https://img.shields.io/badge/CrewAI-Multi--Agent-purple.svg)](https://crewai.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Features

- **Per-candidate evidence-first pipeline** - each changed function is investigated and classified in an isolated LLM context (investigation → classification → evidence report)
- **Deterministic seeding & gating** - BinDiff candidate selection, compact evidence gathering, and CVE enrichment run without any LLM; every report finding must trace back to a candidate assessment
- **Frontier expansion** - deterministically pulls in changed call-neighbours of findings and patched-only functions for further analysis rounds (default 1 round)
- **Cross-function correlation** - evidence-backed merges link a source in one function to a sink in another without loosening anti-hallucination guards
- **Docker-based binary analysis** - IDA + BinExport + BinDiff + TRAP + CodeQL in a container
- **MCP integration** - query-only servers for BinDiff results and CodeQL databases
- **Multi-LLM support** - OpenAI, Google Gemini, Anthropic Claude, DeepSeek with per-stage model selection
- **Structured outputs** - Pydantic models validated at every stage (CandidateInvestigation → CandidateAssessment → VulnerabilityReport)
- **OpenTUI dashboard** - concurrent work units, isolated operation logs, evidence/output/error tabs, mouse and keyboard navigation, responsive layouts, and selectable text

## Architecture

### Pipeline Overview

```
INPUT: V_vuln + V_patched (ELF x86_64 binaries)
          │
          ▼
┌─────────────────────────────────────────────┐
│  Docker Container - Preprocessing            │
│                                              │
│  IDA Headless Analysis (both binaries)       │
│         │                                    │
│   ┌─────┴─────┐                              │
│   ▼           ▼           (parallel)         │
│ BinExport   TRAP Extraction                  │
│   → BinDiff   → CodeQL DB Construction       │
└─────┬──────────┬────────────────────────────┘
      │          │
      ▼          ▼
┌─────────────────────────────────────────────┐
│  Deterministic Seed Layer (no LLM)           │
│                                              │
│  • BinDiff candidate ranking                 │
│  • Compact per-candidate evidence gathering  │
│  • CVE intelligence pre-fetch (NVD, EPSS,    │
│    CISA KEV, GitHub PoC Index, ExploitDB)    │
└──────────────────┬──────────────────────────┘
                   │
                   ▼
┌─────────────────────────────────────────────┐
│  CandidatePipeline - per candidate (LLM)     │
│                                              │
│  for each changed function (isolated ctx):   │
│    ① Investigation → hypotheses + evidence   │
│       requests (bounded deterministic rounds)│
│    ② Classification → findings + scoped CWE  │
│                                              │
│  Frontier expansion (default 1 round):       │
│    changed neighbours + patched-only funcs   │
└──────────────────┬──────────────────────────┘
                   │
                   ▼
┌─────────────────────────────────────────────┐
│  Evidence Report Crew (LLM) + finalization   │
│                                              │
│  • Correlate assessments (evidence-backed    │
│    cross-function merges via correlated_from)│
│  • Write VulnerabilityReport                 │
│  • Validate provenance; recompute CVSS;      │
│    downgrade uncorroborated verified claims  │
└──────────────────┬──────────────────────────┘
                   ▼
         VulnerabilityReport (structured output)
```

### Agent Architecture

The LLM stages assembled in `agents/crew.py` (deterministic candidate selection and
evidence gathering run first, in the CLI, with no LLM):

| Stage | Crew factory | Tools | Output |
|-------|--------------|-------|--------|
| ① Investigation | `create_candidate_investigation_crew` | BinQL MCP | `CandidateInvestigation` |
| ② Classification | `create_candidate_classification_crew` | None (scoped CWE) | `CandidateAssessment` |
| ③ Report | `create_evidence_report_crew` | None (synthesis) | `VulnerabilityReport` |

See [docs/agents.md](docs/agents.md) for the full per-stage description.

### Module Structure

```
src/patchpoc/
├── cli.py                     # CLI entry point & per-candidate orchestration
├── tui_launcher.py            # Launches the Bun/OpenTUI frontend
├── runtime/                   # Structured event contract and NDJSON backend
├── agents/                    # Per-candidate analysis pipeline
│   ├── crew.py                # Investigation / classification / report crews
│   ├── candidate_pipeline.py  # CandidatePipeline (per-candidate state machine)
│   ├── analysis_loop.py       # Report finalization + quality scoring
│   ├── llm_hooks.py           # LLM call logging & tool-call counters
│   └── tasks/                 # Task definitions
├── tools/                     # Shared tool modules
│   ├── cve.py                 # CVE intelligence (NVD, EPSS, KEV, GitHub PoCs)
│   ├── web_search.py          # DuckDuckGo search + page fetch
│   ├── mcp.py                 # MCP client (Diff :8891, BinQL :8892)
│   ├── codeql_builder.py      # Deterministic evidence + frontier discovery
│   └── diff_builder.py        # Deterministic BinDiff candidate seeding
├── preprocessing/             # Docker preprocessing orchestration
│   ├── artifacts.py           # Locate & validate BinExport/CodeQL/BinDiff outputs
│   ├── cache.py               # SHA-256 hash-based binary pair caching
│   └── docker.py              # Container execution & docker-compose control
├── schemas/
│   └── models.py              # Pydantic analysis and report models
└── config/
    └── llm_config.py          # Multi-backend LLM configuration
```

## Installation

```bash
git clone https://github.com/anhhung04/patchpoc.git
cd patchpoc

# Install with uv (recommended)
uv pip install -e .

# Or with pip
pip install -e .

# Configure
cp .env.example .env
# Set the required provider, model, base URL, and API key

# Install the OpenTUI frontend (requires Bun 1.3+)
make tui-install
```

## Quick Start

```bash
# Full pipeline: preprocessing + multi-agent analysis
patchpoc --vuln ./bins/vulnerable --patched ./bins/patched --cve CVE-2024-1234

# The same analysis in the interactive OpenTUI dashboard
patchpoc-tui --vuln ./bins/vulnerable --patched ./bins/patched \
  --cve CVE-2024-1234 --output ./output --start-servers

# JSON output
patchpoc --vuln ./bins/vulnerable --patched ./bins/patched --cve CVE-2024-1234 --output-json report.json

# Analyze more candidate functions
patchpoc --vuln ./bins/vulnerable --patched ./bins/patched --cve CVE-2024-1234 --count 20

# Control frontier expansion (0 disables; default 1 round)
patchpoc --vuln ./bins/vulnerable --patched ./bins/patched --cve CVE-2024-1234 --expand-depth 0

# Skip preprocessing (use pre-computed outputs)
patchpoc --vuln ./bins/vulnerable --patched ./bins/patched --cve CVE-2024-1234 \
  --skip-preprocessing --output ./precomputed/

# Using Make
make run VULN=./bins/vulnerable PATCHED=./bins/patched CVE=CVE-2024-1234
make preprocess VULN=./bins/vulnerable PATCHED=./bins/patched
make analyze OUTPUT=./output CVE=CVE-2024-1234
make tui VULN=./bins/vulnerable PATCHED=./bins/patched CVE=CVE-2024-1234
```

`patchpoc` keeps its original argument syntax and Rich final report. `patchpoc-tui`
accepts those same arguments, runs the same analysis function, and renders its structured
events without starting Rich Live alongside OpenTUI.

### OpenTUI dashboard preview

Wide (160×45):

![PatchPOC OpenTUI wide layout](docs/screenshots/patchpoc-wide.png)

Compact (110×30) and narrow (70×22):

![PatchPOC OpenTUI compact layout](docs/screenshots/patchpoc-compact.png)
![PatchPOC OpenTUI narrow layout](docs/screenshots/patchpoc-narrow.png)

The workflow keeps one stable row per candidate and rolls its investigation, evidence
requests, and classification rounds into a single detail view. Activity separates LLM and
tool operations, while Issues contains only actionable warnings and errors. Select text
with the mouse to copy it, and use the responsive single-pane view in narrow terminals.

## Configuration

### LLM Configuration

Copy `.env.example` to `.env` and set all required LLM values:

```dotenv
PATCHPOC_LLM_MODEL=deepseek-v4-pro
PATCHPOC_LLM_BASE_URL=https://opencode.ai/zen/go/v1
PATCHPOC_LLM_API_KEY=replace-with-your-key
```

Model identifiers containing `claude` use Anthropic's native Messages API. Other model
identifiers require an OpenAI-compatible chat-completions endpoint. Model identifiers
are always passed through unchanged.

### Docker Services

```bash
# Build preprocessing image
make docker-build-preprocessor

# Start MCP servers
make docker-up

# View logs
make docker-logs
```

MCP servers:
- **Diff MCP** (`:8891`) - BinDiff results query
- **BinQL MCP** (`:8892`) - CodeQL database queries

## Models & Output

### Vulnerability Report

The final output is a `VulnerabilityReport` containing the executive summary,
binary context, classified findings, optional CVE correlation, diagnostics, and recommendations.
CVE intelligence is fetched before the crew runs and is incorporated into the same report
rather than routed through a separate orchestration branch.

Each vulnerability finding includes: function name, CWE ID, severity, CVSS estimate, root cause, patch description, source→sink paths, call chains, exploitation primitives, and trigger analysis.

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

## Tech Stack

- **CrewAI** - Multi-agent orchestration
- **FastMCP** - Model Context Protocol servers
- **Pydantic** - Structured output schemas
- **IDA Pro** - Binary disassembly / decompilation
- **BinDiff** - Binary diffing
- **CodeQL** - Semantic code analysis
- **Docker** - Preprocessing containerization
- **DuckDuckGo Search** - Feature context discovery
- **Python 3.12+** - Core runtime
- **Bun 1.3+ / OpenTUI Solid** - Interactive terminal frontend

## Benchmark Results

Evaluated on 52 real CVEs across 8 open-source C projects, with CVE selection guided by prior binary analysis literature and NVD records.

| Metric | Value |
|--------|-------|
| **Dataset** | 52 CVEs, 8 projects (curl, openssl, libtiff, libxml2, openjpeg, ffmpeg, php-src, binutils) |
| **VIR** (detection) | 98.1% (51/52) |
| **VCA-exact** (CWE match, normalized) | 94.2% (49/52) |
| **VCA-hierarchy** (CWE hierarchy-aware) | 94.2% (49/52) |
| **Mean CVSS delta** | 1.37 |
| **Mean confidence** | 0.88 |
| **Mean analysis time** | 232.9s per binary pair |

**Per-project breakdown:**

| Project | N | VIR% | VCA-exact% | VCA-hier% | CVSS delta | Conf |
|---------|---|------|-----------|-----------|------------|------|
| binutils | 6 | 100.0 | 66.7 | 100.0 | 1.02 | 0.87 |
| curl | 6 | 100.0 | 100.0 | 100.0 | 1.87 | 0.87 |
| ffmpeg | 8 | 100.0 | 50.0 | 100.0 | 1.51 | 0.84 |
| libtiff | 7 | 100.0 | 57.1 | 85.7 | 1.16 | 0.89 |
| libxml2 | 7 | 85.7 | 71.4 | 71.4 | 1.30 | 0.88 |
| openjpeg | 5 | 100.0 | 60.0 | 100.0 | 1.14 | 0.91 |
| openssl | 8 | 100.0 | 50.0 | 87.5 | 1.54 | 0.91 |
| php-src | 5 | 100.0 | 60.0 | 100.0 | 1.36 | 0.89 |

CWE hierarchy-aware matching uses a taxonomy of 110 CWEs with parent-child relationships. A detected CWE scores 1.0 for exact match, 0.8 for parent/child, 0.6 for grandparent, and 0.4 for same-category. VCA-hierarchy counts any match scoring >= 0.6.

Run the evaluation:

```bash
PYTHONPATH=src python3 benchmark/scripts/evaluate.py
```

## Development

```bash
make dev-install
make test       # run the pytest suite
make lint
make format
make check-all  # Python checks plus OpenTUI typecheck and tests
```

## License

MIT License
