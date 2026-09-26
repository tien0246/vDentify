# vDentify

> Binary patch diffing and vulnerability analysis, staged over evidence-gated LLM agents

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![CrewAI](https://img.shields.io/badge/CrewAI-Staged%20Agents-purple.svg)](https://crewai.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Features

- **Per-candidate evidence-first pipeline** - each changed function is investigated and classified in an isolated LLM context (investigation → classification), then assembled into a deterministic report
- **Deterministic seeding & gating** - BinDiff candidate selection and compact evidence gathering run without any LLM; every report finding must trace back to a candidate assessment
- **Optional frontier expansion** - can pull in changed call-neighbours of findings and patched-only functions for further analysis rounds (disabled by default)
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
│  Four sequential steps:                      │
│   1. before binary → TRAP + BinExport        │
│   2. after binary  → TRAP + BinExport        │
│   3. BinDiff over both BinExport files       │
│   4. both TRAP roots → one shared CodeQL DB  │
└─────┬──────────┬────────────────────────────┘
      │          │
      ▼          ▼
┌─────────────────────────────────────────────┐
│  Deterministic Seed Layer (no LLM)           │
│                                              │
│  • BinDiff candidate ranking                 │
│  • Compact per-candidate evidence gathering  │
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
│  Optional frontier expansion (default 0):    │
│    changed neighbours + patched-only funcs   │
└──────────────────┬──────────────────────────┘
                   │
                   ▼
┌─────────────────────────────────────────────┐
│  Deterministic report + finalization          │
│                                              │
│  • Copy classified candidate findings        │
│  • Build compact aggregate narrative         │
│  • Validate provenance and remove            │
│    unsupported source/sink claims            │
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
| ③ Report | deterministic CLI builder | None | `VulnerabilityReport` |

See [docs/agents.md](docs/agents.md) for the full per-stage description.

### Module Structure

```
src/vdentify/
├── cli.py                     # CLI entry point & per-candidate orchestration
├── tui_launcher.py            # Launches the Bun/OpenTUI frontend
├── runtime/                   # Structured event contract and NDJSON backend
├── agents/                    # Per-candidate analysis pipeline
│   ├── crew.py                # Investigation / classification crews
│   ├── candidate_pipeline.py  # CandidatePipeline (per-candidate state machine)
│   ├── analysis_loop.py       # Deterministic report provenance finalization
│   ├── llm_hooks.py           # LLM call logging & tool-call counters
│   └── tasks/                 # Task definitions
├── tools/                     # Shared tool modules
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
git clone https://github.com/anhhung04/vdentify.git
cd vdentify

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
# Full pipeline: preprocessing + staged agent analysis
vdentify --vuln ./bins/vulnerable --patched ./bins/patched

# The same analysis in the interactive OpenTUI dashboard
vdentify-tui --vuln ./bins/vulnerable --patched ./bins/patched \
  --output ./output --start-servers

# JSON output
vdentify --vuln ./bins/vulnerable --patched ./bins/patched --output-json report.json

# Analyze more candidate functions
vdentify --vuln ./bins/vulnerable --patched ./bins/patched --count 20

# Frontier expansion is opt-in (default 0; set a positive depth to enable)
vdentify --vuln ./bins/vulnerable --patched ./bins/patched --expand-depth 0

# Skip preprocessing (use pre-computed outputs)
vdentify --vuln ./bins/vulnerable --patched ./bins/patched \
  --skip-preprocessing --output ./precomputed/

# Using Make
make run VULN=./bins/vulnerable PATCHED=./bins/patched
make preprocess VULN=./bins/vulnerable PATCHED=./bins/patched
make analyze OUTPUT=./output
make tui VULN=./bins/vulnerable PATCHED=./bins/patched
```

`vdentify` keeps its original argument syntax and Rich final report. `vdentify-tui`
accepts those same arguments, runs the same analysis function, and renders its structured
events without starting Rich Live alongside OpenTUI.

### OpenTUI dashboard preview

Wide (160×45):

![vDentify OpenTUI wide layout](docs/screenshots/vdentify-wide.png)

![vDentify OpenTUI compact layout](docs/screenshots/vdentify-compact.png)
![vDentify OpenTUI narrow layout](docs/screenshots/vdentify-narrow.png)

The workflow keeps one stable row per candidate and rolls its investigation, evidence
requests, and classification rounds into a single detail view. Activity separates LLM and
tool operations, while Issues contains only actionable warnings and errors. Select text
with the mouse to copy it, and use the responsive single-pane view in narrow terminals.

## Configuration

### LLM Configuration

Copy `.env.example` to `.env` and set all required LLM values:

```dotenv
VDENTIFY_LLM_MODEL=deepseek-v4-pro
VDENTIFY_LLM_BASE_URL=https://opencode.ai/zen/go/v1
VDENTIFY_LLM_API_KEY=replace-with-your-key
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
binary context, classified findings, diagnostics, and recommendations.

Each vulnerability finding includes: function name, CWE ID, qualitative severity, root cause, patch description, source→sink paths, call chains, exploitation primitives, and trigger analysis.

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

## Research Benchmark

`vdentify-benchmark` measures the pipeline against official
[AIxCC](https://archive.aicyberchallenge.com/challenges/) native challenges. It
is static-only: the agent never sees AIxCC metadata, patch files, source
locations, PoVs, sanitizer output, CVEs, or advisories.

The unit is a `(challenge, vulnerability, harness)` binary pair. Vulnerable
source is patched with the official AIxCC `good_patch`; delta challenges without
declared vulnerabilities provide negative controls by comparing the delta with
its base. The default pinned manifest contains vulnerability cases only;
negative controls appear only in the synced case set
(`VDENTIFY_BENCHMARK_ALL_CASES=1`). Both sides are built through the challenge's pinned OSS-Fuzz tooling
using its default compiler, fuzzing engine, and sanitizer configuration. The
oracle is derived from unstripped binaries and remains outside the agent
workspace.

```bash
make bench-sync                                   # fetch official AIxCC metadata
make bench-build                                  # build native C/C++ cases in parallel
make bench-run                                    # run concurrently using .env (4 slots)
make bench-evaluate
make bench-report
```

Reports include dataset/build yield, detection precision/recall/F1/MCC,
localization Recall@1/5/10 and MRR, exact CWE and CWE-family scores, evidence
quality, token/tool usage, phase time and disk usage. Specificity and
false-positive rate include the negative sample count and 95% confidence
intervals. No model flag or gold/silver split is used. Builds need Linux x86_64
with Docker. See
**[docs/benchmark.md](docs/benchmark.md)**.

## Tech Stack

- **CrewAI** - Multi-agent orchestration
- **FastMCP** - Model Context Protocol servers
- **Pydantic** - Structured output schemas
- **IDA Pro** - Binary disassembly / decompilation
- **BinDiff** - Binary diffing
- **CodeQL** - Semantic code analysis
- **Docker** - Preprocessing containerization
- **Python 3.12+** - Core runtime
- **Bun 1.3+ / OpenTUI Solid** - Interactive terminal frontend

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
