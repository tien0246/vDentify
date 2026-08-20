# AIxCC Native C/C++ Benchmark

`vdentify-benchmark` evaluates the static binary-analysis pipeline against
official AIxCC challenge metadata. It does not use ARVO, hand-curated CVEs,
gold/silver splits, or a model command-line flag.

## Dataset

`sync` enumerates all `afc-*` repositories and `challenges/*` branches from
the official `AIxCyberChallenge` GitHub organization. It pins repository
commits, challenge metadata, vulnerability metadata, and official good patches.
Both agent classification and benchmark scoring use the vendored
`knowledge/cwe-catalog.json` generated from MITRE's Comprehensive View.

TEMPORARY: `load_cases` currently ignores the synced manifest and returns the
ten pinned cases in `src/vdentify/benchmark/pinned_cases.py`, so `build` and
`run` work without a `sync` pass and two machines measure the same ten cases.
The workspace still needs `dataset/raw` for the patches the manifest names.
Delete that module and the branch in `load_cases` to restore discovery.

The benchmark unit is one `(challenge, vulnerability, harness)` case. The
vulnerable challenge source is the `before` revision and the official
`good_patch` produces the `after` revision. Challenges without a declared
vulnerability and official good patch are recorded as excluded; broad
`base_ref`-to-delta snapshots are not treated as negative controls.

Cases with C, C++, or mixed C-family changes are accepted. Cases without any
C-family source change are excluded. DWARF remains the final check that the
changed code actually belongs to the built target.

## Isolation

Source metadata, patches, source locations, unstripped binaries, DWARF and
oracles remain under the benchmark workspace. vDentify receives only stripped
`before` and `after` binaries. The benchmark invokes the normal `vdentify`
console command and reads the model and endpoint from `.env`.

Binary pairs are built through the pinned AIxCC tooling revision's own
OSS-Fuzz contract, with fuzzing instrumentation removed. `build_fuzzers` runs
with `--sanitizer none`, `COVERAGE_FLAGS=`, `SANITIZER_FLAGS=-pthread` and
`AFL_LLVM_ALLOWLIST=/dev/null`.
The pipeline's primary input is decompiled pseudocode, and SanitizerCoverage's
per-basic-block `__sanitizer_cov_trace_pc_guard` call, its per-comparison
`__sanitizer_cov_trace_cmp` call, and AFL++'s per-edge counter update all
decompile into every changed function, where they outnumber the statements the
patch changed. On the mongoose case this drops instrumentation call sites in the
target from 2605 to 11, all of them inside the fuzzing driver's own code, which
no analysis stage reads.

`-pthread` puts back the one thing the sanitizer carried that is not
instrumentation: `-fsanitize=address` and `-fsanitize=fuzzer` both make clang
link `libpthread`, and a harness Makefile that links a thread-using static
library without naming `-lpthread` itself was relying on that. `compile` only
falls back to `SANITIZER_FLAGS_${SANITIZER}` when `SANITIZER_FLAGS` is unset, so
setting it replaces an empty default rather than dropping a flag.

`AFL_LLVM_ALLOWLIST` is AFL++'s partial-instrumentation allowlist: only
functions matching an entry are instrumented, so an allowlist with no entries
instruments nothing while `afl-clang-fast` still behaves as the driver expects.
The engine stays `afl` for a reason that is about `$LIB_FUZZING_ENGINE` rather
than about fuzzing: `compile_libfuzzer` leaves the flag `-fsanitize=fuzzer`
there, which instruments the whole target whenever a project compiles and links
in one command -- the normal shape for a single-file harness that includes the
library. `compile_honggfuzz` puts a `-fsanitize-coverage=` value back into
`COVERAGE_FLAGS`. `compile_afl` leaves a plain archive path, which is a linker
input wherever it lands and instruments nothing. `--engine none` sources no
script, but then nothing populates `$LIB_FUZZING_ENGINE` and no harness has a
`main`; naming AFL++'s driver and runtime by hand makes the value two paths, and
a CMake project forwards `$ENV{LIB_FUZZING_ENGINE}` to the linker as one
filename.

Nothing else is overridden, in particular not `CFLAGS`: the image default keeps
`-gline-tables-only`, which oracle extraction needs to map the patch's source
lines onto binary functions. The engine, sanitizer, and environment overrides
are part of the case digest and of the binary cache key, so changing them
rebuilds rather than reusing binaries built under the previous flags.

Benchmark runs use the normal `VDENTIFY_CANDIDATE_FUNCTION_COUNT` analysis
budget. Candidate ranking favors stable before/after function identities, then
high-confidence BinDiff correspondences. `--audit-all` remains an explicit
diagnostic mode and is not used for benchmark scoring because it changes the
production analysis contract and can make rebuild-wide binary drift dominate
LLM cost.

`--force` verifies that the run directory actually went away instead of suppressing the
errors. Removal is not all-or-nothing when part of the tree was written by another
account, so a suppressed failure left the directory part old and part gone and
preprocessing restarted on top of it; the case now reports which artifacts survived.
Interrupting a batch removes the preprocessing containers before joining the pool —
`docker run` outlives the process that started it and an interrupt only reaches the main
thread, so a worker blocked on a container would otherwise wait for it to finish on its
own while it kept writing into an abandoned run directory.

## Metrics

- Dataset and build: metadata validity, build success, preprocessing success,
  binary-diff success, source-to-function mapping coverage.
- Detection: TP, FP, FN, TN, precision, recall, F1, specificity, FPR and MCC.
- Localization: candidate Recall@1, Recall@5, Recall@10 and MRR.
- Classification: exact CWE precision/recall/F1 and hierarchy-derived CWE-family
  precision/recall/F1 using the same vendored MITRE graph as the agent.
- Evidence: unsupported evidence, agent errors, and pipeline limitations.
- Cost: preprocessing/analysis time, LLM/tool calls, prompt/completion/total/
cached/reasoning tokens, disk usage and failed LLM calls.

The confusion matrix is case-level: each positive case contributes one TP or
FN, and each negative case contributes one TN or FP. Localization averages use
completed vulnerability cases only. Specificity and FPR include Wilson 95%
confidence intervals and the negative sample count. AIxCC contains relatively
few official negative controls, so these intervals must be reported with the
point estimates.

Runtime impact and PoV execution are not scored because vDentify is a static-only
analyzer and AIxCC CWE metadata does not define a common deployment threat model.

## Commands

```bash
make bench-sync
make bench-build
make bench-run
make bench-evaluate
make bench-report
```

Use `PROJECT=...` or `CHALLENGE=...` with `bench-build` and `bench-run` only to
rerun a subset. They do not create a separate dataset split.

Build and analysis cases run concurrently using
`VDENTIFY_BENCHMARK_CONCURRENCY` from `.env` (`.env.example` ships `4`; the
in-code default is `1`). It controls how many benchmark **cases** run in
parallel. It is distinct from `VDENTIFY_CANDIDATE_CONCURRENCY`, the other public
concurrency setting, which controls how many **candidate functions** are analyzed
in parallel inside a single vDentify run (`.env.example` ships `5`; the in-code
default is `1`). The two multiply, so raise them together with care.

Each analysis slot owns a Compose project, an MCP port
pair, one case output mount, and a divided share of Docker memory and CodeQL
disk cache. A failed case is recorded and later stages continue so the final
report includes build and pipeline yield.

The workspace layout is:

```text
benchmark-workspace/
  dataset/       pinned AIxCC metadata and patches
  cache/         source, tooling and binary caches
  builds/        stripped binaries and hidden oracle files
  runs/          vDentify logs, report and analysis metrics
  scores.jsonl
  benchmark-report.json
  benchmark-report.md
```

Each `builds/<case_id>/` contains the stripped pair, retained unstripped
binaries, `oracle.json`, `build.json`, and build logs. Each
`runs/<case_id>/` contains `analysis.log`, `report.json`, `run.json`, and an
`analysis/` directory holding the vDentify output for that case (preprocessing
artifacts, `diff-candidates.json`, evidence/audit state, and
`analysis-metrics.json`).

`scores.jsonl` is the machine-readable score for every case, including failed
cases. `benchmark-report.json` aggregates dataset/build/pipeline yield,
detection, localization, exact CWE and CWE-family classification, evidence
quality, wall time, tool/LLM calls, tokens, and disk usage.
`benchmark-report.md` is the concise table-ready summary.
