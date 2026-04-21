# Architecture Overview

PatchPOC is a multi-agent AI system for binary patch vulnerability analysis. It analyzes two ELF x86_64 binaries (vulnerable and patched versions) to localize exploitable vulnerabilities in the unpatched binary.

## System Architecture

```
INPUT: V_vuln + V_patched (ELF x86_64 binaries)
          │
          ▼
┌─────────────────────────────────────────────────────┐
│         Docker Container — Preprocessing             │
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
│  ┌─────────────┐ ┌──────────────┐ ┌──────────────┐  │
│  │ Diff Server  │ │ BinQL Server │ │ CVE Crawler  │  │
│  │ :8891        │ │ :8892        │ │ :8893        │  │
│  │              │ │              │ │              │  │
│  │ • diff_summ  │ │ • run_query  │ │ • search_cve │  │
│  │ • matched_fn │ │ • fn_context │ │ • cve_detail │  │
│  │ • unmatched  │ │ • list_funcs │ │              │  │
│  └─────────────┘ └──────────────┘ └──────────────┘  │
└───────────┬──────────────┬──────────────┬────────────┘
            │              │              │
            ▼              ▼              ▼
┌─────────────────────────────────────────────────────┐
│           CrewAI — Multi-Agent Crew                   │
│                                                      │
│  ① Diff Check Agent ─────────────────────────────→   │
│     Uses: Diff MCP tools                             │
│     Output: DiffCheckResult                          │
│         │                                            │
│         ▼                                            │
│  ② CodeQL Query Agent ───────────────────────────→   │
│     Uses: BinQL MCP tools                            │
│     Output: CodeQLQueryResult                        │
│         │                                            │
│         ▼                                            │
│  ③ Code Analysis Agent ──────────────────────────→   │
│     Uses: Pure reasoning (no tools)                  │
│     Output: CodeAnalysisResult                       │
│         │                                            │
│         ▼                                            │
│  ④ Vulnerability Analysis Agent ─────────────────→   │
│     Uses: CVE Crawler MCP tools (required)             │
│     Output: VulnAnalysisResult                       │
│         │                                            │
│         ▼                                            │
│  ⑤ Report Writer Agent ─────────────────────────→    │
│     Uses: Pure synthesis (no tools)                  │
│     Output: VulnerabilityReport                      │
│                                                      │
└──────────────────────┬──────────────────────────────┘
                       │
                       ▼
              Vulnerability Report
              (Pydantic structured output)
```

## Design Principles

### Separation of Concerns

| Layer | Responsibility | Technology |
|-------|---------------|------------|
| **Preprocessing** | Heavy computation (IDA, BinDiff, CodeQL) | Docker container |
| **Tool Layer** | Query interface to pre-computed data | FastMCP servers |
| **Agent Layer** | Reasoning, classification, reporting | CrewAI agents |
| **Schema Layer** | Typed data contracts between agents | Pydantic models |
| **Config Layer** | Multi-backend LLM selection | YAML + env vars |

### Key Invariants

1. **Docker completes before agents start** — no streaming/async between phases
2. **MCP servers are query-only** — they never trigger computation
3. **Each agent has a single focused responsibility** — no monolithic mega-prompts
4. **All inter-agent communication is typed** — Pydantic models enforce structure
5. **LLM backend is swappable** — any agent can use any supported LLM

## Data Flow

```
Binary Files → IDA Analysis → BinExport/BinDiff → Diff MCP → Diff Check Agent
                                                                    │
Binary Files → IDA Analysis → TRAP Files → CodeQL DB → BinQL MCP → CodeQL Agent
                                                                    │
                                                              Code Analysis Agent
                                                                    │
                                                              Vuln Analysis Agent
                                                                    │
                                                              Report Writer Agent
                                                                    │
                                                              VulnerabilityReport
```

## Project Structure

```
patchpoc/
├── preprocessor/                    # Preprocessing container
│   ├── Dockerfile                   # Multi-stage: IDA + CodeQL + pipeline
│   │                                # Build context: repo root (for shared schemas/ql)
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
│   │   └── server.py                # (:8892)
│   └── cve/                         # CVE lookup server
│       ├── Dockerfile
│       └── server.py                # (:8893)
├── agents/                          # CrewAI multi-agent pipeline
│   ├── diff_check.py                # Diff Check Agent
│   ├── codeql_query.py              # CodeQL Query Agent
│   ├── code_analysis.py             # Code Analysis Agent
│   ├── vuln_analysis.py             # Vulnerability Analysis Agent
│   ├── report_writer.py             # Report Writer Agent
│   ├── crew.py                      # Crew assembly
│   └── tasks/                       # Task definitions
│       ├── diff_check_task.py
│       ├── codeql_query_task.py
│       ├── code_analysis_task.py
│       ├── vuln_analysis_task.py
│       └── report_writing_task.py
├── config/
│   └── llm_config.py                # Multi-backend LLM configuration
├── tests/                           # Test suite
│   ├── test_models.py               # Pydantic model tests
│   ├── test_config.py               # LLM config tests
│   └── test_cli.py                  # CLI argument parsing tests
├── main.py                          # CLI entry point
├── pyproject.toml                   # Project metadata + dependencies
├── docker-compose.yml               # Service orchestration
├── Makefile                         # Build automation
├── config.example.yml               # Configuration template
└── README.md
```
