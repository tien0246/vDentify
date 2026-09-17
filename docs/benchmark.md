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

The benchmark unit is one `(challenge, vulnerability, harness)` case. The
vulnerable challenge source is the `before` revision and the official
`good_patch` produces the `after` revision.

A challenge that declares no vulnerability becomes a **negative case** instead
of being excluded. Its pair is the challenge's own delta read backwards — the
delta state as `before`, `base_ref` as `after` — so the pipeline is asked the
same question every other case asks, and the right answer is no finding. The
first declared harness is built, because a challenge with no vulnerability
carries no harness that reaches one; which harness is built decides whether the
changed functions reach the analysed binary at all, so a negative that produces
no BinDiff candidates is answered correctly for the wrong reason and should be
read as such.

A `full` challenge has no prior state: its `base_ref` names its own branch, so
both sides of the pair would be the same tree. Those, and any challenge with no
declared harness, are excluded as `no_negative_pair`. Every challenge is
therefore either a case or a named exclusion.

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
with `--engine none --sanitizer none`, `COVERAGE_FLAGS=`,
`SANITIZER_FLAGS=-pthread`, and
`LIB_FUZZING_ENGINE=/usr/lib/libVDentifyStandalone.a`.

The pipeline's primary input is decompiled pseudocode, and SanitizerCoverage's
per-basic-block `__sanitizer_cov_trace_pc_guard` call, its per-comparison
`__sanitizer_cov_trace_cmp` call, and AFL++'s per-edge counter update all
decompile into every changed function, where they outnumber the statements the
patch changed. On the mongoose case, removing them drops instrumentation call
sites in the target from 2605 to 0 inside every function the oracle names.

`-pthread` puts back the one thing the sanitizer carried that is not
instrumentation: `-fsanitize=address` and `-fsanitize=fuzzer` both make clang
link `libpthread`, and a harness Makefile that links a thread-using static
library without naming `-lpthread` itself was relying on that. `compile` only
falls back to `SANITIZER_FLAGS_${SANITIZER}` when `SANITIZER_FLAGS` is unset, so
setting it replaces an empty default rather than dropping a flag.

### Why there is no fuzzing engine

`compile` sources `compile_${FUZZING_ENGINE}`, and every engine base-builder
ships contributes more than an entry point. `compile_libfuzzer` leaves the flag
`-fsanitize=fuzzer` in `$LIB_FUZZING_ENGINE`, which instruments the whole target
whenever a project compiles and links in one command -- the normal shape for a
single-file harness that includes the library. `compile_honggfuzz` puts a
`-fsanitize-coverage=` value back into `COVERAGE_FLAGS`, overriding the `-e`.
`compile_afl` leaves a plain archive path that instruments nothing, but that
archive is AFL++'s driver plus `afl-compiler-rt.o`: measured at 34 `__afl_*` and
15 `__sanitizer_cov_*` strings in every binary built that way, in code the
analysis then decompiles. An earlier revision used `--engine afl` with
`AFL_LLVM_ALLOWLIST=/dev/null` to disable the instrumentation pass, which
removed the per-edge counters but kept that driver.

`--engine none` sources no script, so nothing overwrites `$LIB_FUZZING_ENGINE`
and nothing populates it either -- and a harness defines
`LLVMFuzzerTestOneInput`, not `main`, so it will not link. Supplying that entry
point is the engine's whole remaining job, and
`src/vdentify/benchmark/standalone_driver.c` is exactly that: it reads each path
in `argv` and calls the harness once per file. `_add_standalone_driver` compiles
it with the image's own `$CC` into one archive, because `helper.py` offers no
option for naming an extra linker input or mounting a file into a build.

It goes into the **base** image -- the one each project's OSS-Fuzz Dockerfile
declares `FROM`, read by `_project_base_image` -- and not into the project image.
`build_fuzzers` rebuilds the project image itself and has no flag to skip it, so a
layer added there is discarded before the link that needs it: the first attempt
failed on a missing archive whose creation had just been verified in that same
image. The project rebuild derives from the base and `build_image --no-pull` keeps
the local copy, so the base is where the layer survives. The marker that decides
whether the driver is rebuilt carries a digest of the driver, since the base image
keeps its upstream tag and that tag cannot say whether the driver inside it is
current.

Two consequences worth knowing. The build re-tags an image named after an upstream
release, so the local `base-builder` no longer matches the published one; the added
layer is a single archive under a vDentify-specific name, and re-pulling the tag
restores the published image. And the `docker build` passes `--load`: without it
buildx leaves the result in the builder cache while still logging
`naming to <tag> done`, and the tag keeps resolving to the image that was there
before.

It is named as a single path deliberately: a CMake-based project forwards
`$ENV{LIB_FUZZING_ENGINE}` to the linker as one filename, so naming AFL++'s
driver and runtime objects separately made the value two whitespace-separated
paths and the build failed looking for a file whose name contains a space.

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
preprocessing restarted on top of it; the case reports which artifacts survived.

Foreign ownership is the one cause of that, and it is the ordinary case rather than an
edge one: preprocessing runs in a container as root and writes into the bind-mounted run
directory, so the directories holding the artifacts belong to root and the host account
cannot unlink what is inside them. `--force` therefore could not rebuild any case that
had ever been preprocessed — one run failed all eight such cases, each naming the same
CodeQL page dump. A surviving artifact now triggers one reclaim, a container that hands
ownership back with the privileges that took it, and the removal is repeated. The
removal itself stays in-process so the survivor check still sees it, and a survivor after
the reclaim is reported as before.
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
