# Usage Guide

## Complete Pipeline

The full analysis pipeline has two phases:

1. **Preprocessing** - Docker container runs IDA + BinExport + BinDiff + CodeQL
2. **Analysis** - staged CrewAI agents analyze the preprocessed data, one candidate at a time

### Single Command (Full Pipeline)

```bash
make run VULN=./samples/vuln_binary PATCHED=./samples/patched_binary
```

Or using the CLI directly:

```bash
vdentify --vuln ./samples/vuln_binary --patched ./samples/patched_binary
```

Use the interactive frontend with the same arguments:

```bash
vdentify-tui --vuln ./samples/vuln_binary --patched ./samples/patched_binary \
  --output ./output --start-servers
```

The original `vdentify` command remains available and continues to print the Rich final
report. The TUI only changes presentation; both commands produce the same validated
`VulnerabilityReport`.

### Separate Phases

#### Phase 1: Preprocessing Only

```bash
make preprocess VULN=./samples/vuln_binary PATCHED=./samples/patched_binary
```

This produces the output directory:

```
output/
├── inputs/
│   ├── before/
│   │   ├── <before-binary-stem>.BinExport
│   │   └── source-archive/
│   └── after/
│       ├── <after-binary-stem>.BinExport
│       └── source-archive/
├── codeql-db/                  # one shared multi-binary database, keyed by comparison and role
└── diff.BinDiff
```

#### Phase 2: Analysis Only

```bash
make analyze OUTPUT=./output
```

Or:

```bash
vdentify --vuln ./samples/vuln --patched ./samples/patched \
    --output ./output --skip-preprocessing
```

---

## CLI Reference

```
usage: vdentify [-h] --vuln PATH --patched PATH [--output PATH]
               [--count N] [--skip-preprocessing] [--docker-image NAME]
               [--start-servers] [--finalize-review] [--output-json PATH]
               [--verbose]
```

### Required Arguments

| Argument | Description |
|----------|-------------|
| `--vuln PATH` | Path to the vulnerable binary (ELF x86_64) |
| `--patched PATH` | Path to the patched binary (ELF x86_64) |

### Optional Arguments

| Argument | Default | Description |
|----------|---------|-------------|
| `--output PATH` | `./output` | Output directory for preprocessing results |
| `--count N` | `10` | Number of top candidate functions to analyze |
| `--skip-preprocessing` | `false` | Skip Docker preprocessing (use existing output) |
| `--docker-image NAME` | `vdentify-preprocessor` | Docker image name |
| `--start-servers` | `false` | Auto-start MCP servers via docker-compose before analysis |
| `--finalize-review` | `false` | Apply `<output>/review-decisions.json` so only reviewer-accepted assessments become confirmed findings |
| `--output-json PATH` | - | Write JSON report to file |
| `--verbose` | `false` | Enable verbose agent output |

### Examples

```bash
# Basic analysis
vdentify --vuln vuln_httpd --patched patched_httpd

# Analyze with more candidates, verbose output
vdentify --vuln vuln.elf --patched patched.elf --count 20 --verbose

# Re-run analysis on existing preprocessed data
vdentify --vuln vuln.elf --patched patched.elf \
    --output ./previous_output --skip-preprocessing

# Export JSON report
vdentify --vuln vuln.elf --patched patched.elf \
    --output-json report.json
```

---

## Human Review

Analysis reaches a `CandidateAssessment` per candidate on its own. A reviewer then
decides which of those assessments are allowed to become confirmed findings. The
review happens on completed assessments only: nothing pauses mid-run, and no
decision is fed back to an agent.

Every run writes the queue:

```
<output>/review-queue.json
```

Each entry names one assessment, its conclusion, the findings it classified, and an
`assessment_digest` identifying exactly that content.

The TUI (`vdentify-tui`) answers the queue interactively — see
[OpenTUI Controls](#opentui-controls). To review by hand instead, copy the queue, add a
`decision` to each entry you want to rule on, and save it as
`<output>/review-decisions.json`:

```json
[
  {
    "candidate_id": "cand-0001",
    "assessment_digest": "3f1c8a92b7d4e065",
    "decision": "NEEDS_EVIDENCE",
    "reason_code": "callee_semantics_unproven",
    "note": "Callee semantics are not established."
  }
]
```

| Decision | Effect |
|----------|--------|
| `ACCEPT` | The assessment's classified findings are published |
| `REJECT` | The findings are withheld and recorded as an `agent_error` diagnostic |
| `NEEDS_EVIDENCE` | The findings are withheld and recorded as a `pipeline_limitation` diagnostic |
| `NEEDS_EVIDENCE` + `note` | The candidate is **investigated again**, with the note put to the analyst as the question to settle |
| *(no entry)* | Treated as unreviewed: the findings are withheld and reported as `review_undecided` |

`reason_code` is optional. A `note` is what closes the loop: on a `NEEDS_EVIDENCE`
decision it reopens the candidate, and the next `--finalize-review` pass investigates it
again with your direction in the prompt. The direction is put to the analyst as a
question, never as a fact — a re-investigation can still end unresolved, and agreeing
with the reviewer without the evidence is explicitly ruled out in the wording. A
re-investigated candidate carries a conclusion nobody has reviewed yet, so it publishes
no finding and is reported as `review_reinvestigated` until the next review.

Then finalize:

```bash
vdentify --vuln vuln.elf --patched patched.elf \
    --output ./output --skip-preprocessing --finalize-review
```

The finalize pass restores every candidate from the run checkpoint, so it re-runs only
the candidates a note sent back; everything else is rebuilt from the accepted
assessments. An investigation produced under a direction is cached under that direction,
so repeating the pass with the same note is free and changing the note investigates
again.

A decision is refused, and the run fails, when it names a candidate this run did not
assess, decides the same candidate twice, or carries an `assessment_digest` that no
longer matches. The last is a **stale review**: the candidate was re-analysed after
the decision was made, so the judgement belongs to evidence the reviewer never saw
and has to be made again.

---

## Makefile Targets

### Build & Setup

```bash
make install          # Install core dependencies
make dev-install      # Install dev dependencies
make clean            # Remove caches and build artifacts
make tui-install      # Install pinned frontend dependencies with Bun
```

### Development

```bash
make test             # Run test suite
make test-cov         # Run tests with coverage report
make lint             # Run ruff linter
make format           # Format code with black + ruff
make type-check       # Run mypy type checker
make tui-test         # Run Bun frontend tests
make tui-typecheck    # Run strict TypeScript checks
make tui-build        # Build a portable Bun bundle in tui/dist
make check-all        # Run Python checks, frontend types, and frontend tests
```

### Docker

```bash
make docker-build-preprocessor  # Build preprocessing image
make docker-build-diff          # Build Diff MCP server image
make docker-build-binql         # Build BinQL MCP server image
make docker-up                  # Start MCP servers
make docker-down                # Stop all containers
make docker-logs                # View container logs
```

### Analysis

```bash
make preprocess VULN=<path> PATCHED=<path> [OUTPUT=<dir>]
make analyze [OUTPUT=<dir>] [COUNT=<n>]
make run VULN=<path> PATCHED=<path> [OUTPUT=<dir>] [COUNT=<n>]
make tui VULN=<path> PATCHED=<path> [OUTPUT=<dir>] [COUNT=<n>]
```

## OpenTUI Controls

The sidebar is a stable workflow rather than a raw event list. System phases appear once,
and every candidate occupies one row named after its function even when refinement creates
multiple investigation and classification scopes. Selecting a candidate
aggregates its rounds without mixing operations from another candidate.

- Click a work unit, or focus the list with `Tab` and use the arrow keys. Press `Enter`
  to open its detail view in a narrow terminal.
- Use **Activity**, **Evidence**, **Result**, and **Issues** to inspect each stage's LLM/tool
  operations, extracted artifacts, validated results, and actionable warnings or errors.
  Ordinary backend INFO lines are activity, not issues.
- Scroll the focused log with the keyboard or mouse. Once you scroll away from the bottom,
  incoming events do not move the viewport. **Jump to latest** restores follow mode.
- Drag across selectable text to copy it. ANSI control codes are removed before clipboard
  delivery; OSC 52 is attempted before the platform clipboard fallback.
- Cycle **Filter** to show all, running, failed, candidate, system, or report work units.
- Choose **Stop analysis**, then confirm, to send a graceful interrupt to the structured
  backend. Cancelling the confirmation leaves the run untouched.
- When a run finishes, the review prompt opens on the first candidate awaiting a decision.
  It offers the three decisions plus **Write note**, which withholds the findings and
  sends the candidate back to be investigated again under a direction you type. Move with
  `↑`/`↓` (or `j`/`k`), choose with `Enter`, or press `1`–`4` directly. `s` moves past a
  candidate without answering for it; `Esc` closes the prompt and saves whatever has been
  answered. **Review** in the action bar reopens it at the next unanswered candidate.
- Answering the last candidate writes `<output>/review-decisions.json` and offers to copy
  the `--finalize-review` command that republishes the report from the accepted
  assessments only. See [Human Review](#human-review).
- Completed and failed runs remain visible for inspection. Choose **Exit** or press `q`
  after the backend has stopped.
- The dashboard opens in dark mode; the action bar toggles light mode. Set
  `VDENTIFY_TUI_THEME=light` in the environment of `vdentify-tui` to open in light mode.

At 120 columns and above, the dashboard uses a fixed sidebar and detail pane. From 80 to
119 columns the sidebar uses a compact fixed width. Below 80 columns it switches between the
list and detail screens, and below 20 rows it condenses headers and descriptions. Selection,
tabs, and per-scope scroll positions survive layout changes.

---

## Docker Compose Services

```bash
# Start MCP servers (background)
docker compose up -d diff-server binql-server

# Or start all services
docker compose up -d

# Run preprocessor
docker compose --profile preprocess run --rm preprocessor \
    --vuln /data/input/vuln --patched /data/input/patched

# View logs
docker compose logs -f diff-server

# Stop everything
docker compose down
```

---

## Output Format

### Console Output

The CLI logs progress to the console with timestamps. `execute()` frames the run
in phases (`[Phase 1] Docker Preprocessing`, the optional
`[Phase 1.5] Starting MCP Servers`, `[Phase 2] Staged Agent Analysis`, each
followed by a `Complete (<seconds>s)` line and a final
`Analysis complete in <seconds>s`).

Inside phase 2, `run_analysis()` logs, among others:

| Log line | Meaning |
|----------|---------|
| `Analysis model: <model>` | Resolved LLM model for the run |
| `Audit-all mode: analyzing ALL changed functions` | Only with `--audit-all` |
| `MCP server connections:` + summary | Diff and BinQL endpoints in use |
| `Pre-flight OK: binql_tools=<n>` | Required MCP tools are present |
| `Deterministic DiffCheckResult built via MCP: <n> candidates` | Deterministic BinDiff selection result |
| `Evidence set: <n> changed candidates, <n> semantic no-ops` | Deterministic compact evidence result |
| `Candidate analysis worker pool: concurrency=<n>` | Per-candidate LLM concurrency |
| `Candidate execution metrics written to <path>` | Per-candidate metrics artifact |
| `Report saved to <path>` | Only with `--output-json` |

Preprocessing itself logs `[Step 1/4]` through `[Step 4/4]` from inside the
container; see [Docker Preprocessing](preprocessing.md).

### JSON Report

When `--output-json` is specified, the report is written as structured JSON:

```json
{
  "executive_summary": "Analysis of the binary patch reveals...",
  "binary_info": "Target: httpd 2.4.49 → 2.4.50 (ELF x86_64)",
  "total_findings": 2,
  "findings": [
    {
      "function_name": "ap_normalize_path",
      "function_address": "0x4a1230",
      "vulnerability_type": "Path Traversal",
      "cwe_id": "CWE-22",
      "root_cause": "Insufficient path normalization...",
      "patch_description": {
        "what_changed": "Added recursive normalization loop...",
        "how_it_fixes": "Ensures all /../ sequences are resolved..."
      },
      "exploitability": "Remote code execution via crafted URI",
      "attack_vectors": ["HTTP request with path traversal"]
    }
  ],
  "overall_risk_assessment": "Critical risk...",
  "recommendations": ["Update to patched version immediately"]
}
```

---

## Working with Existing Data

If you have pre-computed BinDiff or CodeQL results from other tools:

1. Organize them in the expected directory structure:
   ```
   output/
   ├── inputs/
   │   ├── before/
   │   │   ├── <before-binary-stem>.BinExport
   │   │   └── source-archive/
   │   └── after/
   │       ├── <after-binary-stem>.BinExport
   │       └── source-archive/
   ├── codeql-db/
   └── diff.BinDiff
   ```

   `inputs/<role>/` must contain exactly one `.BinExport` file; the name is not
   fixed. `codeql-db/` is a single multi-binary CodeQL database holding both
   roles - not one database per binary - and must contain
   `codeql-database.yml` and `db-binary/binary.dbscheme`.

2. Run analysis only:
   ```bash
   vdentify --vuln dummy --patched dummy \
       --output ./output --skip-preprocessing
   ```
