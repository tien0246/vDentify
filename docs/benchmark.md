# Benchmark

`vdentify-benchmark` measures vDentify on official
[AIxCC](https://archive.aicyberchallenge.com/challenges/) native C/C++
challenges. The analysis stays static and blind: vDentify receives only two
stripped binaries and never sees patches, source locations, PoVs, sanitizer
output, or CWE metadata.

## Cases

A case is one `(challenge, vulnerability, harness)` binary pair. The vulnerable
challenge source is `before`; the same source with the official `good_patch`
applied is `after`.

```mermaid
flowchart LR
    SRC["challenge source"] --> BEF["before build"]
    SRC --> PATCH["+ good_patch"] --> AFT["after build"]
    subgraph PAIR["binary pair"]
        BEF
        AFT
    end
    PAIR -- "strip" --> VD["vdentify<br/>sees the stripped pair only"]
    PAIR -- "DWARF" --> OR["oracle<br/>changed functions, CWE"]
    VD --> SC["score"]
    OR --> SC
```

The default case set is the pinned manifest in
`src/vdentify/benchmark/pinned_cases.py`: 29 Linux cases plus 9 Windows
variants, 38 vulnerability cases in total. They are the cases the pipeline can
answer end to end. Set `VDENTIFY_BENCHMARK_ALL_CASES=1` to use the full synced
manifest instead, which also contains negative controls (a delta challenge read
backwards, where the correct answer is no finding).

- **Linux** pairs are built with each challenge's pinned OSS-Fuzz tooling, with
  fuzzing instrumentation and sanitizers removed so the decompiled code shows
  only the program. `standalone_driver.c` replaces the fuzzing engine as the
  harness entry point.
- **Windows** variants rebuild the same Linux cases as PE x86-64 with MinGW-w64
  at `-O1` for dav1d, lcms, libxml2, mongoose, and sqlite3
  (`src/vdentify/benchmark/windows/`). Two sqlite3 cases are excluded because
  BinDiff reports no changed function for their MinGW pair.

The oracle (changed functions and expected CWEs) is extracted from the
unstripped binaries and their DWARF, and stays in the benchmark workspace.

## Commands

```mermaid
flowchart LR
    SY["sync"] --> BU["build"] --> RU["run"] --> EV["evaluate"] --> RP["report"]
```

```bash
make bench-sync        # fetch and pin AIxCC metadata and patches
make bench-build       # build binary pairs and oracles
make bench-run         # run vdentify on every case, using the model in .env
make bench-evaluate    # score each case
make bench-report      # write benchmark-report.json and .md
make bench-e2e         # all of the above
```

Pass `PROJECT=<name>` or `CHALLENGE=<id>` to `bench-build` and `bench-run` to
work on a subset. The CLI also accepts `--platform linux|windows|both`
(default `both`). `vdentify-benchmark run` modes:

| Option | Effect |
|---|---|
| (none) | Skip completed cases, run the rest |
| `--rerun-analysis` | Rerun analysis for every case, reuse complete preprocessing |
| `--skip-preprocessing` | Rerun analysis, require existing preprocessing |
| `--preprocess-only` | Build preprocessing artifacts and stop |
| `--force` | Delete run artifacts and redo preprocessing and analysis |

Cases run in parallel slots (`VDENTIFY_BENCHMARK_CONCURRENCY`); each slot has
its own Compose project and MCP port pair. A failed case is recorded and the
remaining cases continue.

## Requirements

Linux x86-64 with Docker. Windows builds also need `x86_64-w64-mingw32-gcc`,
`cmake`, `make`, `uv` (for Meson and Ninja), and the MinGW zlib
(`libz-mingw-w64-dev` on Debian and Ubuntu).

## Metrics

- Build and pipeline yield: build, preprocessing, and BinDiff success.
- Detection: case-level TP, FP, FN, TN, precision, recall, F1, specificity, MCC.
- Localization: Recall@1, Recall@5, Recall@10, MRR of the candidate ranking.
- Classification: exact CWE and CWE-family precision, recall, F1, using the
  same MITRE hierarchy as the classifier.
- Evidence and cost: agent errors, pipeline limitations, report quality,
  tokens, LLM and tool calls, time, and disk use.

`benchmark-report.json` also breaks detection, localization, and
classification down by platform (`by_platform`). A case whose pipeline fails
is not counted as a model miss.

## Workspace

```text
benchmark-workspace/
  dataset/               pinned AIxCC metadata and patches
  cache/                 source, tooling, and binary caches
  builds/<case_id>/      stripped pair, unstripped binaries, oracle.json, build.json, logs
  runs/<case_id>/        preprocessing artifacts, analysis/ (vdentify output),
                         run.json, report.json, analysis.log
  scores.jsonl           one score per case
  benchmark-report.json  aggregate report
  benchmark-report.md    summary table
```
