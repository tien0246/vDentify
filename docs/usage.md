# Usage

## Run an analysis

```bash
vdentify --before ./bin/before --after ./bin/after --start-servers
```

`--start-servers` starts the Diff and BinQL MCP servers with Docker Compose
before the analysis. Without it, start them yourself with `make docker-up`.

The same analysis in the TUI:

```bash
vdentify-tui --before ./bin/before --after ./bin/after --start-servers
```

`vdentify-tui` accepts the same arguments and runs the same analysis; only the
presentation differs.

## CLI options

| Option | Default | Description |
|---|---|---|
| `--before PATH` (`--vuln`) | required | Binary before the change |
| `--after PATH` (`--patched`) | required | Binary after the change |
| `--output DIR` | `./output` | Output directory |
| `--artifacts-dir DIR` | `--output` | Reuse preprocessing artifacts from another directory, read-only |
| `--count N` | `10` | Number of candidate functions to analyse |
| `--audit-all` | off | Analyse every changed function (overrides `--count`) |
| `--model NAME` | from `.env` | Use one model for the whole run |
| `--skip-preprocessing` | off | Use existing artifacts |
| `--preprocess-only` | off | Build the artifacts and stop before analysis |
| `--docker-image NAME` | `vdentify-preprocessor` | Preprocessing image |
| `--start-servers` | off | Start the MCP servers before analysis |
| `--compose-project-name NAME` | none | Isolate auto-started MCP servers |
| `--mcp-diff-port PORT`, `--mcp-binql-port PORT` | 8891, 8892 | Host ports for auto-started servers |
| `--finalize-review` | off | Apply `review-decisions.json` (see below) |
| `--output-json PATH` | none | Also write the report as JSON |
| `-v`, `--verbose` | off | Verbose logging |

Common patterns:

```bash
# Preprocess once, analyse later
vdentify --before b --after a --preprocess-only --output ./out
vdentify --before b --after a --skip-preprocessing --output ./out --start-servers

# JSON report
vdentify --before b --after a --start-servers --output-json report.json
```

## Makefile shortcuts

```bash
make run VULN=<path> PATCHED=<path> [OUTPUT=<dir>] [COUNT=<n>]
make tui VULN=<path> PATCHED=<path> [OUTPUT=<dir>] [COUNT=<n>]
make preprocess VULN=<path> PATCHED=<path> [OUTPUT=<dir>]
make analyze OUTPUT=<dir> [COUNT=<n>]
make docker-up | docker-down | docker-logs
```

## Output directory

| Path | Content |
|---|---|
| `inputs/`, `diff.BinDiff`, `codeql-db/` | Preprocessing artifacts |
| `diff-candidates.json` | Ranked candidate functions |
| `evidence-bundle.json` | Compact before/after evidence per candidate |
| `analysis-state.json` | Candidate states and assessments (checkpoint) |
| `investigation-state.json` | Investigation cache |
| `review-queue.json` | Completed assessments for human review |
| `analysis-metrics.json` | Timings, token usage, tool and LLM call counts |
| `audit/llm-calls.jsonl`, `audit/tool-calls.jsonl` | Every LLM request and response, every tool call |

The report is printed to the console and, with `--output-json`, written as JSON.

## Human review

Every run writes `review-queue.json`: one entry per completed assessment, with
its conclusion, findings, and an `assessment_digest`. To review, copy the
entries you want to decide, add a `decision`, and save them as
`review-decisions.json` in the same directory:

```mermaid
flowchart TD
    RUN["vdentify run"] --> Q["review-queue.json"]
    Q --> H["Reviewer writes<br/>review-decisions.json"]
    H --> F["vdentify --finalize-review"]
    F --> D{"Decision per candidate"}
    D -- "ACCEPT" --> PUB["Findings published"]
    D -- "REJECT, NEEDS_EVIDENCE, or none" --> WH["Findings withheld<br/>with a diagnostic"]
    D -- "NEEDS_EVIDENCE + note" --> RE["Re-investigate and reclassify<br/>with the note as a question"]
    RE --> NEW["New unreviewed result,<br/>withheld"]
    NEW -. "next review" .-> Q
```

```json
[
  {
    "candidate_id": "9c763b6a394e4cdf1864667b",
    "assessment_digest": "...",
    "decision": "NEEDS_EVIDENCE",
    "note": "Establish where the destination object is allocated."
  }
]
```

| Decision | Effect on the report |
|---|---|
| `ACCEPT` | Findings are published |
| `REJECT` | Findings are withheld (`review_rejected`) |
| `NEEDS_EVIDENCE` | Findings are withheld (`review_needs_evidence`) |
| `NEEDS_EVIDENCE` with a `note` | The candidate is investigated again with the note as a question to settle, and reclassified with the note in view. The new result is unreviewed, so it is withheld (`review_reinvestigated`) until the next review |
| no entry | Findings are withheld (`review_undecided`) |

Then apply the decisions:

```bash
vdentify --before b --after a --output ./out --skip-preprocessing \
  --start-servers --finalize-review
```

The note is never treated as evidence: the model must confirm it from the
binary and may keep its own conclusion. A decision is refused when its
`assessment_digest` no longer matches the assessment (a stale review), when it
names a candidate the run did not assess, or when a candidate is decided twice.

## TUI controls

- Select a work unit with the mouse, or `Tab` and the arrow keys; `Enter` opens
  it in narrow terminals.
- Tabs: Activity (LLM and tool operations), Evidence, Result, Issues.
- Filter cycles through all, running, failed, candidate, system, and report units.
- Stop analysis sends a graceful interrupt after confirmation.
- When a run finishes, a review prompt opens for each candidate: the three
  decisions plus Write note. Keys: arrows or `j`/`k`, `Enter`, `1` to `4`,
  `s` to skip, `Esc` to close. Answering the last candidate writes
  `review-decisions.json`.
- `q` exits after the backend has stopped. The action bar toggles light and
  dark mode.
