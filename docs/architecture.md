# Architecture Overview

vDentify is a multi-agent AI system for **1-day binary patch vulnerability analysis**. It analyzes two ELF x86_64 binaries (vulnerable and patched versions) to localize exploitable vulnerabilities in the unpatched binary. No hardcoded binary-specific knowledge is used - works for any target.

## System Architecture

```
INPUT: V_vuln + V_patched (ELF x86_64 binaries)
          │
          ▼
┌─────────────────────────────────────────────────────┐
│         Docker Container - Preprocessing             │
│                                                      │
│   All four steps run sequentially:                   │
│                                                      │
│   Step 1/4: before binary, isolated ida-domain       │
│             session → TRAP + BinExport               │
│   Step 2/4: after binary, isolated ida-domain        │
│             session → TRAP + BinExport               │
│   Step 3/4: BinDiff over both BinExport files        │
│             → diff.BinDiff                           │
│   Step 4/4: both TRAP roots → codeql-db/             │
│             (ONE shared multi-binary database,       │
│              keyed by comparison and role)           │
└───────────┬─────────────────────┬────────────────────┘
            │                     │
            ▼                     ▼
┌─────────────────────────────────────────────────────┐
│            MCP Servers (Tool Layer)                 │
│                                                     │
│  ┌─────────────────────┐    ┌─────────────────────┐ │
│  │ Diff Server :8891   │    │ BinQL Server :8892  │ │
│  │ • diff summary      │    │ • paired evidence   │ │
│  │ • matched functions │    │ • code/asm slices   │ │
│  │ • unmatched funcs   │    │ • call graph + flow │ │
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
│     _validate_report_provenance, then finalize_cvss →│
│     finalize_tool_provenance → finalize_quality →    │
│     synchronize_result: recompute CVSS, downgrade    │
│     uncorroborated verified and source/sink claims,  │
│     attach diagnostics and a QualityScore.          │
│                                                      │
└──────────────────────┬──────────────────────────────┘
                       │
                       ▼
              Vulnerability Report
              (Pydantic structured output)
```

## Agent Context

Agents exchange only validated Pydantic task outputs. Deterministic binary context
is gathered before the relevant crew stage and injected through typed inputs.
Agents do not read or write persistent context files, which prevents stale output
from an earlier run contaminating analysis.

## OpenTUI Runtime

The classic CLI and the TUI share `build_parser()` and the same execution function. The
separate `vdentify-tui` entrypoint launches Bun with the current Python executable and the
repository TUI directory. The frontend then owns the lifecycle of a structured Python
backend:

```text
vdentify-tui arguments
        │
        ▼
Python launcher ── VDENTIFY_PYTHON / VDENTIFY_PROJECT_ROOT
        │
        ▼
Bun + OpenTUI Solid frontend
        │ spawn
        ▼
python -m vdentify.runtime.structured_backend <same arguments>
        │
        ├── stdout: one EventEnvelope JSON object per line
        ├── stderr: logs and tracebacks
        └── output/audit/tui-events.jsonl + tui-result.json
```

The frontend starts the backend with `VDENTIFY_PROJECT_ROOT` as its working directory.
Consequently the shared parser's default `.env` and `docker-compose.yml` paths behave the
same in `vdentify` and `vdentify-tui`.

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
9. **Verified/source-sink claims are gated by same-run tool evidence** - `finalize_tool_provenance` / `_enforce_tool_provenance`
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
vdentify/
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
│   │   └── extractors/              # 12 specialized extractors
│   ├── symbols/                     # FLIRT catalog/probe/selection and PDB loading
│   ├── plugins/binexport/           # Redistributable BinExport IDA plugin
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
│   │   ├── codeql_server.py         # Persistent CodeQL evaluator/decoder runtime
│   │   └── server.py                # (:8892) evidence, slice, graph, and flow tools
├── src/vdentify/
│   ├── cli.py                       # Main orchestrator + deterministic builders
│   ├── tui_launcher.py              # `vdentify-tui` entrypoint (spawns Bun/OpenTUI)
│   ├── report_formatter.py          # Rich-based report display
│   ├── cvss.py                      # CVSS metric parsing and score computation
│   ├── cwe_taxonomy.py              # Shared vendored MITRE taxonomy graph
│   ├── knowledge_loader.py          # Scoped CWE taxonomy retrieval
│   ├── schemas/
│   │   └── models.py                # Pydantic output models
│   ├── config/
│   │   └── llm_config.py            # Multi-backend LLM configuration
│   ├── agents/                      # CrewAI multi-agent pipeline
│   │   ├── candidate_analyst.py     # Candidate investigation + classification
│   │   ├── candidate_pipeline.py    # Per-candidate state machine
│   │   ├── analysis_loop.py         # Deterministic finalization + quality scoring
│   │   ├── llm_hooks.py             # LLM/tool call logging and counters
│   │   ├── vuln_analysis.py         # Cross-candidate finding correlation
│   │   ├── report_writer.py         # Report Writer Agent
│   │   ├── crew.py                  # Active crew assembly
│   │   └── tasks/                   # Task definitions
│   │       └── report_writing_task.py
│   ├── runtime/                     # Structured event contract for the TUI
│   │   ├── events.py                # EventEnvelope model and enums
│   │   ├── event_context.py         # ContextVar-backed scope/candidate identity
│   │   ├── event_sink.py            # Thread-safe NDJSON sink
│   │   ├── candidate_observer.py    # CandidatePipeline → event projection
│   │   ├── logging_bridge.py        # stdlib logging → events
│   │   └── structured_backend.py    # `python -m vdentify.runtime.structured_backend`
│   ├── benchmark/                   # AIxCC research benchmark
│   │   ├── cli.py                   # `vdentify-benchmark` entrypoint
│   │   ├── dataset.py               # Official AIxCC metadata sync
│   │   ├── build.py                 # OSS-Fuzz binary-pair builds
│   │   ├── language.py              # C-family change detection
│   │   ├── diffmap.py               # Source-to-function mapping
│   │   ├── oracle.py                # DWARF-derived ground truth
│   │   ├── runner.py                # Concurrent case execution
│   │   ├── scoring.py               # Detection/localization/CWE scoring
│   │   ├── workspace.py             # Workspace layout
│   │   └── models.py                # Benchmark Pydantic models
│   ├── preprocessing/               # Docker/artifact orchestration
│   │   ├── artifacts.py             # Output layout + artifact discovery
│   │   ├── cache.py                 # SHA-256 binary-pair caching
│   │   └── docker.py                # Container and docker-compose control
│   └── tools/                       # MCP client and deterministic builders
│       ├── mcp.py
│       ├── codeql_builder.py
│       └── diff_builder.py
├── tools/                           # Repository maintenance scripts
│   ├── update_cwe_catalog.py        # Regenerate knowledge/cwe-catalog.json
│   └── signatures/                  # FLIRT signature catalog/release tooling
├── signatures/                      # FLIRT signature database (catalog.json + files/)
├── knowledge/                       # Human references and CodeQL documentation
├── tui/                             # Bun + OpenTUI Solid frontend
├── tests/                           # Pytest suite (42 test modules + fixtures)
├── pyproject.toml                   # Project metadata + dependencies
├── docker-compose.yml               # Service orchestration
├── Makefile                         # Build automation
├── .env.example                     # Configuration template
└── README.md
```
