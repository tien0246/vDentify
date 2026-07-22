# Architecture Overview

PatchPOC is a multi-agent AI system for **1-day binary patch vulnerability analysis**. It analyzes two ELF x86_64 binaries (vulnerable and patched versions) to localize exploitable vulnerabilities in the unpatched binary. No hardcoded binary-specific knowledge is used - works for any target.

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
│            MCP Servers (Tool Layer)                 │
│                                                     │
│  ┌─────────────────────┐    ┌─────────────────────┐ │
│  │ Diff Server :8891   │    │ BinQL Server :8892  │ │
│  │ • diff summary      │    │ • paired context    │ │
│  │ • matched functions │    │ • focused call edges│ │
│  │ • unmatched funcs   │    │ • bounded tracing   │ │
│  └─────────────────────┘    └─────────────────────┘ │
└───────────┬─────────────────────────┬───────────────┘
            │                         │
            ▼                         ▼
┌─────────────────────────────────────────────────────┐
│           Analysis Pipeline                          │
│                                                      │
│  DETERMINISTIC SEEDING (no LLM):                     │
│                                                      │
│  ① BinDiff Candidate Selection ─────────────────→    │
│     Fixed ordering contract; Output: DiffCheckResult  │
│         │                                            │
│  ② Compact Evidence per Candidate ──────────────→    │
│     FunctionEvidencePair (code, edges, strings,      │
│     diff hunks); no-ops dropped                      │
│         │                                            │
│  PER-CANDIDATE ANALYSIS (CandidatePipeline):         │
│    for each candidate, isolated LLM context:         │
│                                                      │
│  ③ Investigation Agent (LLM) ───────────────────→    │
│     Evidence analysis + WeaknessHypotheses (no CWE)  │
│     Bounded deterministic evidence work-order rounds │
│     Output: CandidateInvestigation                   │
│         │                                            │
│  ④ Classification Agent (LLM, scoped CWE) ──────→    │
│     Findings + CWE + CVSS metrics                    │
│     Output: CandidateAssessment                      │
│                                                      │
│  FRONTIER EXPANSION (default 1 round, no LLM select):│
│     discover_frontier_functions: changed one-hop     │
│     neighbours of findings + patched-only functions; │
│     each round runs another CandidatePipeline.       │
│                                                      │
│  ⑤ Evidence Report Crew (LLM) ──────────────────→    │
│     Correlate assessments (evidence-backed merges    │
│     via correlated_from), then write the report      │
│     Output: VulnerabilityReport                      │
│                                                      │
│  DETERMINISTIC FINALIZATION:                         │
│     _validate_report_provenance + finalize_result:   │
│     recompute CVSS, downgrade uncorroborated verified│
│     and source/sink claims, attach diagnostics.      │
│                                                      │
└──────────────────────┬──────────────────────────────┘
                       │
                       ▼
              Vulnerability Report
              (Pydantic structured output)
```

## Agent Context

Agents exchange only validated Pydantic task outputs. CVE intelligence and
deterministic binary context are fetched before the relevant crew stage and
injected through typed inputs. Agents do not read or write persistent context
files, which prevents stale output from an earlier run contaminating analysis.

## OpenTUI Runtime

The classic CLI and the TUI share `build_parser()` and the same execution function. The
separate `patchpoc-tui` entrypoint launches Bun with the current Python executable and the
repository TUI directory. The frontend then owns the lifecycle of a structured Python
backend:

```text
patchpoc-tui arguments
        │
        ▼
Python launcher ── PATCHPOC_PYTHON / PATCHPOC_PROJECT_ROOT
        │
        ▼
Bun + OpenTUI Solid frontend
        │ spawn
        ▼
python -m patchpoc.runtime.structured_backend <same arguments>
        │
        ├── stdout: one EventEnvelope JSON object per line
        ├── stderr: logs and tracebacks
        └── output/audit/tui-events.jsonl + tui-result.json
```

The frontend starts the backend with `PATCHPOC_PROJECT_ROOT` as its working directory.
Consequently the shared parser's default `.env` and `docker-compose.yml` paths behave the
same in `patchpoc` and `patchpoc-tui`.

The data flow is one-way. The frontend parses NDJSON incrementally and reduces validated
events into run, candidate, scope, operation, artifact, diagnostic, and view state. The UI
projects all scopes belonging to one candidate into one workflow row while retaining the
scope identities for audit and detail views. Stop sends an interrupt to the backend process;
there is no per-candidate command protocol. Terminal state remains visible until `q` or
**Exit**, so backend failures do not disappear with the alternate screen.

### Event and audit separation

The structured protocol uses one versioned envelope with a monotonic sequence, UTC
timestamp, run/scope/candidate identity, group, category, lifecycle status, optional
operation identity, compact message, and JSON data. Full prompts and large tool results
never enter this UI protocol.

The existing audit directory remains authoritative. LLM and tool hooks continue to write
full redacted records and provenance to `llm-calls.jsonl` and `tool-calls.jsonl`. The event
sink adds compact UI projections to `tui-events.jsonl`; it does not replace audit,
checkpoint, usage, or provenance storage. The final Pydantic result is exposed separately
as `tui-result.json`.

### Scope model

Scopes are backend-created work-unit identities. System scopes cover preprocessing, MCP
startup/preflight, candidate selection, and compact evidence. Initial candidate scopes use
`candidate:<id>:<stage>:r<round>`; frontier scopes prefix that identity with the frontier
round. Report scopes are `report:correlation` and `report:writer`, followed by explicit
finalization scopes. A `ContextVar`-backed event context carries these identities safely
through nested stages and concurrent candidate threads. The frontend never synthesizes a
candidate or scope ID.

## 1-Day Analysis Focus

PatchPOC is designed for **1-day vulnerability analysis** - analyzing patches for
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
| **Config Layer** | Multi-backend LLM selection | Project `.env` file |
| **Runtime Projection** | Scoped event context and thread-safe NDJSON sinks | Pydantic + JSONL |
| **Frontend** | Interactive projection of the shared runtime | Bun + OpenTUI Solid |

### Key Invariants

1. **Docker completes before agents start** - no streaming/async between phases
2. **BinDiff candidate selection is deterministic** - no LLM needed
3. **Compact evidence gathering is deterministic** - data gathering only
4. **Investigation and Classification use LLM** - GenAI-driven reasoning per candidate
5. **MCP servers are query-only** - they never trigger computation
6. **Each stage has a single focused responsibility** - no monolithic mega-prompts
7. **All inter-stage communication is typed** - Pydantic models enforce structure
8. **Every report finding traces back to a candidate assessment** - `_validate_report_provenance`
9. **Verified/source-sink claims are gated by same-run tool evidence** - `_enforce_tool_provenance`
10. **LLM backend is swappable** - any stage can use any supported LLM
11. **No hardcoded binary-specific knowledge** - works for any target

## Data Flow

```
Binary Files → IDA Analysis → BinExport/BinDiff → Diff MCP → Candidate Selection (deterministic)
                                                                    │
                                                              DiffCheckResult
                                                                    │
Binary Files → IDA Analysis → TRAP Files → CodeQL DB → BinQL MCP → Compact Evidence (deterministic)
                                                                    │
                                                          FunctionEvidencePair (per candidate)
                                                                    │
                                              ┌─────────── CandidatePipeline (per candidate) ───────────┐
                                              │ Investigation Agent (LLM) → CandidateInvestigation       │
                                              │ Classification Agent (LLM) → CandidateAssessment         │
                                              └──────────────────────────────┬───────────────────────────┘
                                                                    │
                                                    Frontier Expansion (default 1 round, no LLM select)
                                                                    │
                                              Evidence Report Crew (LLM): correlate → VulnerabilityReport
                                                                    │
                                              Deterministic finalization (validate provenance, gate claims)
```

## CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--audit-all` | off | Audit all changed functions (not just top candidates) |
| `--expand-depth N` | config (1) | Frontier-expansion rounds after the initial pass (0 disables) |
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
│   ├── qlpack.yml                   # CodeQL library-pack manifest
│   ├── Binary.qll                   # Public CodeQL class library
│   ├── controlflow/                  # Control-flow model
│   ├── dataflow/                     # Local decompiler data flow
│   └── internal/                     # Schema-backed implementation classes
├── mcp_servers/                     # Query-only MCP servers
│   ├── diff/                        # BinDiff query server
│   │   ├── Dockerfile
│   │   └── server.py                # (:8891)
│   ├── binql/                       # CodeQL database query server
│   │   ├── Dockerfile
│   │   └── server.py                # (:8892) context and call-edge queries
├── src/patchpoc/
│   ├── cli.py                       # Main orchestrator + deterministic builders
│   ├── report_formatter.py          # Rich-based report display
│   ├── knowledge_loader.py          # Scoped CWE taxonomy retrieval
│   ├── schemas/
│   │   └── models.py                # Pydantic output models
│   ├── config/
│   │   └── llm_config.py            # Multi-backend LLM configuration
│   ├── agents/                      # CrewAI multi-agent pipeline
│   │   ├── codeql_query.py          # CodeQL Query Agent
│   │   ├── deep_code_analyst.py     # Code Analysis Agent
│   │   ├── vuln_analysis.py         # Vulnerability Analysis Agent
│   │   ├── report_writer.py         # Report Writer Agent
│   │   ├── crew.py                  # Crew assembly + bypass logic
│   │   └── tasks/                   # Task definitions
│   │       ├── codeql_query_task.py
│   │       ├── deep_analysis_task.py
│   │       ├── vuln_analysis_task.py
│   │       └── report_writing_task.py
│   ├── preprocessing/               # Docker/artifact orchestration
│   └── tools/                       # MCP, CVE, web, deterministic builders
├── knowledge/                       # Human references and CodeQL documentation
├── tests/                           # Pytest suite
│   ├── test_deterministic_builders.py # Extraction, analysis, chain tests
│   ├── test_models.py               # Pydantic model tests
│   ├── test_config.py               # LLM config tests
│   ├── test_cli.py                  # CLI argument parsing tests
│   ├── test_cve_server.py           # CVE intelligence server tests
│   └── test_knowledge_loader.py     # Knowledge base loader tests
├── pyproject.toml                   # Project metadata + dependencies
├── docker-compose.yml               # Service orchestration
├── Makefile                         # Build automation
├── .env.example                     # Configuration template
└── README.md
```
