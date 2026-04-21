# Architecture Overview

PatchPOC is a multi-agent AI system for **1-day binary patch vulnerability analysis**. It analyzes two ELF x86_64 binaries (vulnerable and patched versions) to localize exploitable vulnerabilities in the unpatched binary. No hardcoded binary-specific knowledge is used — works for any target.

## System Architecture

```
INPUT: V_vuln + V_patched (ELF x86_64 binaries)
          │
          ▼
┌─────────────────────────────────────────────────────┐
│         Docker Container - Preprocessing             │
│                                                      │
│   Step 1: IDA Headless Analysis (sequential)         │
│           ├─ vuln binary  → .i64 database            │
│           └─ patched binary → .i64 database          │
│                                                      │
│   Step 2: Parallel Branches                          │
│   ┌──────────────────┬──────────────────────┐        │
│   │ Branch A          │ Branch B              │       │
│   │ BinExport (vuln)  │ TRAP Extract (vuln)   │       │
│   │ BinExport (patch) │ TRAP Extract (patch)  │       │
│   │ BinDiff           │ CodeQL DB (vuln)      │       │
│   │    ↓              │ CodeQL DB (patch)     │       │
│   │ diff.BinDiff      │    ↓                  │       │
│   │                   │ codeql-db/            │       │
│   └──────────────────┴──────────────────────┘        │
└───────────┬─────────────────────┬────────────────────┘
            │                     │
            ▼                     ▼
┌─────────────────────────────────────────────────────┐
│            MCP Servers (Tool Layer)                   │
│                                                      │
│  ┌─────────────────┐ ┌──────────────┐ ┌───────────┐ │
│  │ Diff Server      │ │ BinQL Server │ │CVE Crawler│ │
│  │ :8891            │ │ :8892        │ │ :8893     │ │
│  │                  │ │              │ │           │ │
│  │ • diff_summary   │ │ • run_query  │ │• web_searc│ │
│  │ • matched_funcs  │ │ • fn_context │ │• web_fetch│ │
│  │ • unmatched_funcs│ │ • list_funcs │ │• cve_detai│ │
│  │                  │ │ • trace_call │ │• epss_scor│ │
│  │                  │ │   ers/ees    │ │           │ │
│  └─────────────────┘ └──────────────┘ └───────────┘ │
└───────────┬──────────────┬──────────────┬────────────┘
            │              │              │
            ▼              ▼              ▼
┌─────────────────────────────────────────────────────┐
│           Analysis Pipeline                          │
│                                                      │
│  DETERMINISTIC DATA GATHERING (CLI preprocessing):   │
│                                                      │
│  ① BinDiff Candidate Selection ─────────────────→    │
│     Deterministic: selects changed functions          │
│     Output: DiffCheckResult                          │
│         │                                            │
│  ② CodeQL Context Extraction ───────────────────→    │
│     Deterministic: decompiled code, call chains      │
│     Uses: BinQL MCP tools + recursive tracing        │
│     Output: CodeQLQueryResult                        │
│         │                                            │
│  GENAI ANALYSIS (CrewAI agents with LLM):            │
│         │                                            │
│  ③ Code Analysis Agent ─────────────────────────→    │
│     LLM: Analyzes decompiled code diffs              │
│     Uses: BinQL MCP + CVE tools (web_search,         │
│           web_fetch) + workspace tools                │
│     Output: CodeAnalysisResult                       │
│         │                                            │
│  ④ Vulnerability Analysis Agent ────────────────→    │
│     LLM: Classifies findings, assigns CWE/CVSS      │
│     Uses: CVE Crawler MCP tools + workspace tools    │
│     Output: VulnAnalysisResult                       │
│         │                                            │
│  ⑤ Report Writer Agent ────────────────────────→     │
│     LLM: Synthesizes final report                    │
│     Uses: workspace tools (reads prior agent notes)  │
│     Output: VulnerabilityReport                      │
│                                                      │
│  ITERATIVE REFINEMENT (auto, up to N rounds):        │
│     After initial analysis, extracts context gaps    │
│     (needs_more_context) from CodeAnalysisResult.    │
│     Creates a lightweight refinement crew            │
│     (CodeQL→CodeAnalysis→VulnAnalysis) targeting     │
│     specific functions. Merges new findings into     │
│     the final report with deduplication.             │
│                                                      │
│  RECURSIVE DISCOVERY (optional, --max-depth N):      │
│     After initial analysis, discovers related         │
│     functions from callers/callees/diff-added calls   │
│     and runs additional analysis rounds.              │
│                                                      │
└──────────────────────┬──────────────────────────────┘
                       │
                       ▼
              Vulnerability Report
              (Pydantic structured output)
```

## Agent Workspace (Persistent Memory)

All agents have sandboxed file I/O within the output directory:

| Tool | Purpose |
|------|---------|
| `workspace_write` | Write/append analysis notes, web search results, intermediate context |
| `workspace_read` | Read files written by other agents or previous iterations |
| `workspace_list` | List workspace contents to discover available context |

Workspace tools enable cross-agent knowledge sharing. For example, the Code Analysis agent
can write CVE research to `cve_context.md`, which the Vuln Analysis agent then reads.
All paths are sandboxed — traversal attempts are rejected.

## 1-Day Analysis Focus

PatchPOC is designed for **1-day vulnerability analysis** — analyzing patches for
vulnerabilities where public exploits typically do not yet exist. Web search
queries target vendor advisories, CVE descriptions, function documentation,
and source code context rather than exploit databases or PoC repositories.

## Design Principles

### Separation of Concerns

| Layer | Responsibility | Technology |
|-------|---------------|------------|
| **Preprocessing** | Heavy computation (IDA, BinDiff, CodeQL) | Docker container |
| **Tool Layer** | Query interface to pre-computed data | FastMCP servers |
| **Data Gathering** | Deterministic context extraction | CLI preprocessing |
| **Agent Layer** | GenAI reasoning, classification, reporting | CrewAI agents + LLM |
| **Schema Layer** | Typed data contracts between agents | Pydantic models |
| **Config Layer** | Multi-backend LLM selection | YAML + env vars |

### Key Invariants

1. **Docker completes before agents start** — no streaming/async between phases
2. **BinDiff candidate selection is deterministic** — no LLM needed
3. **CodeQL context extraction is deterministic** — data gathering only
4. **Code Analysis and Vuln Analysis use LLM** — GenAI-driven reasoning
5. **MCP servers are query-only** — they never trigger computation
6. **Each agent has a single focused responsibility** — no monolithic mega-prompts
7. **All inter-agent communication is typed** — Pydantic models enforce structure
8. **LLM backend is swappable** — any agent can use any supported LLM
9. **No hardcoded binary-specific knowledge** — works for any target
10. **Web search focuses on advisories, not exploits** — 1-day analysis paradigm

## Data Flow

```
Binary Files → IDA Analysis → BinExport/BinDiff → Diff MCP → Candidate Selection (deterministic)
                                                                    │
                                                              DiffCheckResult
                                                                    │
Binary Files → IDA Analysis → TRAP Files → CodeQL DB → BinQL MCP → CodeQL Context (deterministic)
                                                                    │
                                                              CodeQLQueryResult
                                                                    │
                                                              Code Analysis Agent (LLM)
                                                                    │
                                                              Vuln Analysis Agent (LLM)
                                                                    │
                                                              Report Writer Agent (LLM)
                                                                    │
                                                              VulnerabilityReport
                                                                    │
                                                         ┌──────────┴──────────┐
                                                         │ Recursive Discovery  │
                                                         │ (optional rounds)    │
                                                         └─────────────────────┘
```

## CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--audit-all` | off | Audit all changed functions (not just top candidates) |
| `--max-depth N` | 3 | Max recursive discovery rounds (0 = disabled) |
| `--count N` | 10 | Max BinDiff candidates to analyze |

## Project Structure

```
patchpoc/
├── preprocessor/                    # Preprocessing container
│   ├── Dockerfile                   # Multi-stage: IDA + CodeQL + pipeline
│   ├── requirements.txt
│   ├── assets/                      # IDA Pro installer (symlink, gitignored)
│   ├── scripts/
│   │   └── preprocess.py            # Main preprocessing orchestrator
│   ├── pipeline/
│   │   ├── ida_analysis.py          # IDA headless via ida-domain
│   │   ├── binexport.py             # BinExport generation
│   │   ├── bindiff.py               # BinDiff execution
│   │   ├── trap_extractor.py        # TRAP file extraction
│   │   └── codeql_builder.py        # CodeQL DB construction
│   ├── extractor/                   # Binary extractors (from binary2codeql)
│   │   ├── binary_extractor.py
│   │   ├── trap_writer.py
│   │   └── extractors/              # 10 specialized extractors
│   └── codeql-pack/binary/          # CodeQL extractor pack
│       ├── codeql-extractor.yml     # Extractor metadata for "binary" language
│       └── tools/autobuild.sh       # No-op (TRAP generated externally)
├── schemas/                         # Shared schemas (single source of truth)
│   └── binary.dbscheme              # CodeQL database schema
├── ql/                              # Shared QL library
│   └── Binary.qll                   # CodeQL class library
├── mcp_servers/                     # Query-only MCP servers
│   ├── diff/                        # BinDiff query server
│   │   ├── Dockerfile
│   │   └── server.py                # (:8891)
│   ├── binql/                       # CodeQL database query server
│   │   ├── Dockerfile
│   │   └── server.py                # (:8892) + recursive tracing
│   └── cve/                         # CVE intelligence server
│       ├── Dockerfile
│       └── server.py                # (:8893) web_search, web_fetch, cve_detail
├── src/patchpoc/
│   ├── cli.py                       # Main orchestrator + deterministic builders
│   ├── workspace_tools.py           # Sandboxed file I/O for agent workspace
│   ├── report_formatter.py          # Rich-based report display
│   ├── knowledge_loader.py          # Vulnerability pattern knowledge base
│   ├── schemas/
│   │   └── models.py                # Pydantic output models
│   ├── config/
│   │   └── llm_config.py            # Multi-backend LLM configuration
│   ├── agents/                      # CrewAI multi-agent pipeline
│   │   ├── codeql_query.py          # CodeQL Query Agent
│   │   ├── code_analysis.py         # Code Analysis Agent
│   │   ├── vuln_analysis.py         # Vulnerability Analysis Agent
│   │   ├── report_writer.py         # Report Writer Agent
│   │   ├── crew.py                  # Crew assembly + bypass logic
│   │   └── tasks/                   # Task definitions
│   │       ├── codeql_query_task.py
│   │       ├── code_analysis_task.py
│   │       ├── vuln_analysis_task.py
│   │       └── report_writing_task.py
│   └── knowledge/                   # Vulnerability pattern files
│       └── vuln-patterns/           # CWE pattern knowledge base
├── tests/                           # Test suite (400+ tests)
│   ├── test_deterministic_builders.py # Extraction, analysis, chain tests
│   ├── test_models.py               # Pydantic model tests
│   ├── test_config.py               # LLM config tests
│   ├── test_cli.py                  # CLI argument parsing tests
│   ├── test_cve_server.py           # CVE intelligence server tests
│   └── test_knowledge_loader.py     # Knowledge base loader tests
├── pyproject.toml                   # Project metadata + dependencies
├── docker-compose.yml               # Service orchestration
├── Makefile                         # Build automation
├── config.example.yml               # Configuration template
└── README.md
```
