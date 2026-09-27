# Architecture

vDentify answers one question for a pair of binaries: which weakness did the
change from `before` to `after` remove? The pipeline has deterministic stages
around two LLM stages, and the LLM stages only ever see one candidate function
at a time.

## Pipeline

```mermaid
flowchart TD
    IN[/"before + after binaries"/]

    subgraph DOCKER["1. Preprocessing (Docker)"]
        IDA["IDA via ida_domain<br/>FLIRT and PDB symbols"] --> BX["BinExport + TRAP"]
        BX --> BD["BinDiff"]
        BX --> CQ["CodeQL database"]
    end

    subgraph MCP["2. MCP servers"]
        DIFF["Diff MCP"]
        BINQL["BinQL MCP"]
    end

    subgraph DET["Deterministic, no LLM"]
        SEL["3. Candidate selection<br/>diff-candidates.json"]
        EVD["4. Compact evidence<br/>evidence-bundle.json"]
    end

    subgraph CAND["Per candidate, in parallel"]
        INV["5. Investigation<br/>LLM + BinQL tools"]
        CLS["6. Classification<br/>LLM, scoped CWE taxonomy"]
        GATE{"7. Gates"}
    end

    IN --> IDA
    BD --> DIFF
    CQ --> BINQL
    DIFF --> SEL --> EVD
    BINQL --> EVD
    EVD --> INV
    BINQL -. "tool calls" .-> INV
    INV -- "CandidateInvestigation" --> CLS
    CLS -- "CandidateAssessment" --> GATE
    GATE --> REV["8. Human review<br/>optional"]
    REV --> REP[["9. VulnerabilityReport"]]
```

1. **Preprocessing** extracts both binaries with IDA (through `ida_domain`),
   applies FLIRT signatures, writes BinExport files and TRAP facts, runs
   BinDiff, and builds one shared CodeQL database. Results are cached by the
   hash of the binary pair. See [preprocessing.md](preprocessing.md).
2. **MCP servers** expose those artifacts read-only. See
   [mcp-servers.md](mcp-servers.md).
3. **Candidate selection** ranks BinDiff matches whose similarity is below 1
   and whose confidence is at least `VDENTIFY_DETERMINISTIC_SEED_MIN_CONFIDENCE`,
   and keeps the top `--count` (default 10). Functions present on one side only
   are recorded as unmatched. The ranking is written to `diff-candidates.json`
   before any LLM call.
4. **Compact evidence** pairs each candidate's before and after sides:
   pseudocode diff hunks, callers, callees, strings, and analysis status. It is
   written to `evidence-bundle.json`.
5. **Investigation** is one CrewAI agent per candidate. It starts from the diff
   hunks, can call BinQL tools to read more code, and can load one of the
   analysis procedures in `src/vdentify/analysis_skills/` (for example
   `bounds-capacity-guard` or `object-lifetime-reclamation`). It returns
   weakness hypotheses with evidence and an evidence status, but no final CWE.
6. **Classification** is a second agent with no tools. It maps each retained
   hypothesis to a CWE using only a taxonomy slice scoped from the hypothesis,
   taken from the vendored MITRE catalog in `knowledge/cwe-catalog.json`.
7. **Gates** drop findings that cannot be used: an unresolved or unsupported
   hypothesis, a weakness placed on the after side, a CWE that is a Pillar or a
   discouraged mapping, or evidence that does not bind to the candidate.
8. **Human review** is optional. Every run writes `review-queue.json`; a
   reviewer can accept, reject, or send a candidate back with a note. See
   [usage.md](usage.md#human-review).
9. **Report assembly** copies classified findings into the
   `VulnerabilityReport` without another LLM call and records diagnostics for
   everything that was withheld.

## Candidate states

Each candidate moves through `pending`, `context_ready`, `investigating`, and
ends in one of four states:

```mermaid
stateDiagram-v2
    [*] --> pending
    pending --> context_ready: evidence collected
    context_ready --> investigating
    investigating --> concluded: assessment
    investigating --> agent_error: unusable model output
    state concluded {
        supported
        rejected
        insufficient
    }
    concluded --> context_ready: reviewer note
```

| State | Meaning |
|---|---|
| `supported` | Evidence establishes the weakness; findings are reportable |
| `rejected` | The change is not a security fix |
| `insufficient` | The evidence does not settle the question |
| `agent_error` | The model's output could not be used |

State is checkpointed to `analysis-state.json` after every transition, so an
interrupted run resumes where it stopped. The checkpoint is tied to a digest of
the prompts, output schemas, tools, and model; changing any of them starts the
analysis over. If the LLM endpoint keeps failing after its retries (HTTP 5xx,
429, timeouts, connection errors), the run fails instead of recording an
agent error, so it can be run again.

## Main data models

All models are Pydantic classes in `src/vdentify/schemas/models.py`.

| Model | Produced by |
|---|---|
| `DiffCheckResult` | Candidate selection |
| `EvidenceBundle`, `FunctionEvidencePair` | Compact evidence |
| `CandidateInvestigation`, `WeaknessHypothesis` | Investigation |
| `CandidateClassification`, `CweAdjudication` | Classification |
| `CandidateAssessment`, `VulnerabilityFinding` | Candidate result after gates |
| `VulnerabilityReport` | Report assembly |

## Source layout

```text
src/vdentify/
  cli.py                 CLI entry point and run orchestration
  tui_launcher.py        Starts the Bun/OpenTUI frontend
  review.py              Human review queue and decisions
  report_formatter.py    Rich console report
  cwe_taxonomy.py        CWE graph used by classification and scoring
  agents/                Investigation and classification crews, candidate pipeline, gates
  analysis_skills/       Analysis procedures the investigator can load
  config/                .env loading and LLM adapters (OpenAI-compatible, Anthropic)
  preprocessing/         Docker preprocessing, artifact discovery, cache
  runtime/               Structured event stream used by the TUI
  schemas/               Pydantic models
  tools/                 MCP client, deterministic candidate and evidence builders
  benchmark/             vdentify-benchmark (AIxCC)
preprocessor/            Code that runs inside the preprocessing container
mcp_servers/             Diff and BinQL MCP servers
ql/, schemas/            CodeQL library and binary.dbscheme database contract
signatures/              FLIRT signature catalog
tui/                     OpenTUI frontend (Bun)
```
