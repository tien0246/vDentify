# Research Benchmark

A static-only benchmark for measuring PatchPOC against real security patches,
built from [ARVO](https://github.com/n132/ARVO-Meta), a reproduction dataset
derived from OSS-Fuzz.

The benchmark is a separate program, `patchpoc-benchmark`. It owns a dataset, a
deterministic selection, and a scoring model, and it drives `patchpoc` as a
black box by invoking the same console script a user would. Nothing
benchmark-specific lives in the analysis pipeline.

## What a case is

A case is a **(repository, fix_commit, fuzz_target)** triple — not an OSS-Fuzz
issue. Several ARVO records that share one patch and target collapse into a
single multi-label case, so a widely-reported bug is not counted several times.

Case identity is a digest of the normalized repository URL, the fix commit, and
the fuzz target. The same manifest always yields the same case IDs.

## Scope: C only

The benchmark covers patches to **C** code. C++ is excluded: name mangling,
templates, and aggressive inlining make the mapping from a changed source line
to a single affected function far less direct, so a C++ case would measure the
oracle's attribution as much as the analysis under test.

**ARVO's `language` column cannot be used for this.** It records the OSS-Fuzz
*project* setting, not the language of the patched file — curl, libarchive,
lcms, and net-snmp are all C projects that ARVO labels `c++`. Filtering on it
would simultaneously admit C++ patches and discard most genuine C ones.

Two signals are used instead, in increasing order of authority:

1. **The changed source paths**, classified by conventional C and C++ suffixes
   (`patchpoc.benchmark.language`). Available during `qualify`, so a C++ case
   never enters the candidate pool and is never built. A patch touching both
   languages is `mixed` and is rejected too: a change spanning the boundary
   cannot have its effect attributed to C.
2. **`DW_AT_language` of the compilation units** that actually compiled the
   changed files, checked during `build`. This is what the compiler recorded, so
   it settles cases the suffix cannot — a `.h` compiled into a C++ translation
   unit, for instance. A disagreement rejects the case as
   `unsupported_language`.

## What the agent never sees

- No PoC, no sanitizer output, no crash log, no CVE, and no advisory text.
  `crash_output` is dropped at import; `crash_type` is retained only as an
  oracle label.
- No symbols and no debug info: every binary handed to the pipeline is
  `strip --strip-all`, verified to have kept `.text` byte-identical while losing
  its symbol table and every `.debug*` section.
- No oracle. Oracles live under `builds/` and are never copied into a trial
  workspace.

## Scope: covered crash families

ARVO's crash label is the sanitizer's report of an observed *symptom* — not a
root cause, and not a CWE. It is used only to scope and stratify the dataset;
the weakness classification of a gold case is a separate adjudicated judgement
made from the patch itself.

Sixteen families are covered, spanning spatial memory safety, uninitialized
reads, and temporal/lifetime errors. Two groups are excluded:

- **Labels naming no weakness** — `UNKNOWN` and `Segv on unknown address` say
  only that the process died, and one ARVO row carries a sanitizer usage error
  rather than a crash class. None can scope or stratify anything.
- **Families with fewer than 5 cases** — `Object-size`, `Container-overflow`,
  `Stack-use-after-scope`, `Stack-buffer-underflow`, `Strcpy-param-overlap`,
  `Non-positive-vla-bound-value`, `Incorrect-function-pointer-type`. A family
  with a handful of cases yields a per-family F1 that is nearly all noise, and
  the benchmark reports macro F1 by weakness family.

The covered set is a fixed literal in `patchpoc.benchmark.crashtype`, with the
case count that justified each entry recorded beside it, so the dataset is
auditable rather than dependent on a runtime threshold.

Scoping runs **after** deduplication, because merging is what gives a case its
full label set. Only one covered label is required: an `UNKNOWN` on one of
several merged reports does not discard a case that another report classifies.

## Qualification

ARVO's published patch-location accuracy is 89.4%, so every record is re-checked
rather than trusted. Qualification runs in two tiers.

**Static**, from the ARVO row alone:

| Rejection | Meaning |
| --- | --- |
| `multi_commit_fix` | `fix_commit` names more than one commit |
| `malformed_fix_commit` | `fix_commit` is not a full git SHA |
| `submodule_fix` | ARVO marks the fix as landing in a submodule |
| `missing_repository` / `missing_fuzz_target` | Field absent |
| `out_of_scope_crash_family` | No covered crash family on the merged case |

**Git-verified**, against real git objects (`--git-verify`):

| Rejection | Meaning |
| --- | --- |
| `merge_commit` | The fix commit does not have exactly one parent |
| `unknown_commit` | The commit is not reachable in the repository |
| `empty_source_diff` | `parent..fix` changes no line |
| `unsupported_language` | The patch changes C++ or mixed-language sources |

Only two commits are needed, so the default path is a depth-2 fetch of the fix
commit into a bare repository. Hosts that refuse to serve a bare SHA fall back
to fetching all branches — a capability difference between git servers, not a
guess about the data.

Each qualified case records the exact `parent(fix_commit) -> fix_commit` pair and
the SHA-256 of the raw diff bytes for that pair, so a case stays reproducible
even if the upstream branch is later rewritten.

**Build-verified**, during `build`:

| Rejection | Meaning |
| --- | --- |
| `build_failed` | Either revision failed to compile the target |
| `binary_unchanged` | Both revisions produced byte-identical `.text` |
| `patch_not_in_binary` | No changed source line maps into the target |
| `mapping_ambiguous` | A changed path matched more than one compiled file, or its ranges lie outside every sized function symbol |
| `unsupported_language` | `DW_AT_language` shows the changed units are not C |
| `preprocessing_failed` | Oracle extraction or strip verification failed |

## Selection

Results are reported as a macro average over projects before a micro average, so
selection interleaves projects round-robin rather than sampling flat: within a
project cases are ordered by digest, and projects are visited in the order of
their own best digest. Both levels are deterministic.

`candidate-selection.json` records the **complete** ranking, not just the chosen
subset. A previously published split can be pinned so that growing the candidate
pool never moves a case that has already been annotated.

Default sizes are 100 gold and 500 silver. Gold cases run three trials per
model; silver runs one. Preprocessing runs once per case and is shared by every
trial.

## Build configuration

Both revisions are built from one image with one configuration, so the only
difference between the two binaries is the patch: clang, `-O2 -g`, **no
sanitizer**, and the **standalone** fuzzing engine.

Three properties of the OSS-Fuzz `compile` contract shape the implementation,
all established against real ARVO images:

1. With `FUZZING_ENGINE=none`, `compile` builds no engine at all and still links
   `$LIB_FUZZING_ENGINE`, which does not exist in the image. The engine archive
   is assembled from the image's own `StandaloneFuzzTargetMain.c`, written to the
   baked-in path so that a `build.sh` hard-coding `-lFuzzingEngine` also
   resolves. A stub `LLVMFuzzerMutate` covers targets that reference the
   libFuzzer-only mutator API.
2. `compile` overwrites `CXXFLAGS` with `$CFLAGS $CXXFLAGS_EXTRA`. Passing
   `CXXFLAGS` has no effect, so the optimization and debug level come from
   `CFLAGS`.
3. `FUZZING_LANGUAGE` is mandatory in recent images and ignored by older ones, so
   it is always set.

The checkout holding a revision is found by asking each repository under `/src`
whether it contains the commit. No project name, directory name, or path layout
is assumed.

Some projects' `build.sh` branches on `$SANITIZER` and `exit 1`s on an
unrecognized value. Those cases fail the build and are recorded as
`build_failed`; build success rate is a reported dataset metric, not something
worked around per project.

## Oracle

Derived from the **unstripped** build, before stripping:

- **Function ranges** from the ELF symbol table, so a reported address can be
  attributed to a function.
- **A DWARF line map**, read as rows whose extent runs to the next row in the
  same sequence — a row records where a statement begins, so bare statement
  addresses would understate the changed region.
- **Changed instruction ranges**, obtained by resolving the patch's changed
  source lines through that line map. Ranges are merged but never straddle a
  function boundary.

A repository-relative diff path is matched to a compiled DWARF path on a
directory boundary. An exact match wins; two different compiled files matching
one path is `mapping_ambiguous`, not a guess.

## Metrics

Reported as a **macro average over projects first**, then a micro average over
cases, each with a bootstrap 95% percentile interval. The macro interval
resamples project means, so its width reflects how much the answer depends on
which projects were sampled.

- **Dataset and build** — qualification yield, build success, patch-in-binary,
  preprocessing success.
- **Localization** — Recall@1/5/10, MRR, nDCG@10, and unmatched-function hit
  rate. Scored over the deterministic candidate ranking, which is written to
  `diff-candidates.json` before any LLM stage so ranking quality is measured
  independently of what the agents concluded. The unmatched hit rate is measured
  only over affected functions the ranking missed, because that is the gap an
  unmatched list exists to close.
- **Findings** — detection recall, and function-level precision/recall/F1 under
  **maximum bipartite matching**, so three findings naming one affected function
  are one correct attribution rather than three.
- **Classification** — CWE exact, accepted-ancestor, hierarchy score, and macro
  F1 by weakness family and by project.

  Macro F1 covers only classes with at least `--minimum-class-support` cases
  (default 10). At one observation an F1 can only be 0.0 or 1.0, so averaging
  such classes in would report how the dataset was sampled rather than how the
  system behaved. Classes below the floor are excluded from the average and
  reported separately — named, with their case counts, and pooled into one F1 —
  so the scope of the headline number is visible rather than implied. When no
  class reaches the floor the report says `not measurable` instead of printing a
  number.

  A class that only ever appears as a *prediction*, never as ground truth, is not
  a class of the dataset and is not listed. That mistake is already counted as a
  false negative against the class that should have been predicted; inventing a
  phantom class would only obscure the real ones.
- **Evidence quality** — verified-finding accuracy, provenance-gate pass rate,
  unsupported-claim rate, and agent-error versus pipeline-limitation rate. A
  claim the provenance gate rejected is visible in the artifact: the gate clears
  `verified` but leaves the verification prose behind.
- **Performance** — preprocessing and analysis wall time, per-candidate latency,
  LLM and tool calls, prompt/completion/total/cached/reasoning tokens, cache hit
  rate, failed LLM calls (retries), disk, and host peak RSS.
  `host-peak-rss-bytes` is measured per trial via `os.wait4`, so it is that
  trial's own peak rather than a high-water mark across the whole run. It covers
  the `patchpoc` process tree the benchmark spawns; the preprocessing and MCP
  containers are children of the Docker daemon rather than of the benchmark, so
  it is a floor on total memory rather than the whole picture, and it is named
  accordingly.

## Which model actually ran

`--model` is passed through to `patchpoc`, which overrides the `.env` model
**and clears per-agent model overrides**, so the whole run demonstrably uses one
model. The resolved model is written into `analysis-metrics.json`, and
`evaluate` compares it against the requested one, failing the trial on a
mismatch.

This is verified rather than assumed for a reason: without it a run configured
for one model in `.env` would be reported under whatever name the benchmark was
invoked with, and every cross-model comparison would be wrong in a way no
downstream check could detect.

Timeouts default to none. IDA, CodeQL, and a large analysis can legitimately run
for many hours, so `--preprocess-timeout` and `--analysis-timeout` exist as a
guard against an unattended hang, not as an opinion about how long the work
should take.
- **Stability** — finding-set Jaccard, CWE agreement, and token/time variation
  across the three gold trials.

Failures are always attributed to a stage — `dataset`, `build`, `pipeline`,
`agent`, or `infrastructure` — so a weak agent and a broken container are never
indistinguishable in the aggregate.

### Deliberately not scored

- **CVSS.** An OSS-Fuzz crash label carries no threat model, so there is nothing
  to score a severity vector against.
- **Case-level precision and false-positive rate.** This dataset contains only
  positive security patches, so a precision figure computed over it would
  describe the dataset, not the system.

Both are printed in every report's "Not scored" section.

## Workspace layout

```
benchmark-workspace/
  arvo.db                       pinned dataset, verified by SHA-256
  manifest/
    cases.jsonl                 qualified cases
    rejected.jsonl              every exclusion with its reason
    candidate-selection.json    complete deterministic ranking
    annotations.jsonl           adjudicated gold annotations
    qualification.json          release, stats, provenance
  repos/                        bare git caches
  builds/<case_id>/
    before, after               stripped binaries handed to the pipeline
    before.unstripped, after.unstripped
    oracle.json                 ground truth, never exposed to an agent
    build.json                  build record and provenance
  artifacts/<case_id>/          preprocessing artifacts, reused read-only
    artifact-hashes.json        digests of the shared artifacts, computed once
  trials/<model>/<case_id>/trial-N/
  reports/
```

## Running it

```bash
make bench-sync                                  # fetch and verify arvo.db
make bench-qualify                               # re-qualify, select, pin
make bench-build SPLIT=gold LIMIT=10             # build revisions, derive oracles
make bench-run SPLIT=gold MODEL=<identifier>     # preprocess once, then trials
make bench-evaluate SPLIT=gold MODEL=<identifier>
make bench-report SPLIT=gold MODEL=<identifier>
```

Every stage is idempotent and resumable: it skips work whose output already
exists, so a run that dies halfway can be restarted without repeating a
container build or an LLM trial. Pass `--force` to redo it.

Artifact digests for provenance are computed once per case, when preprocessing
runs, and cached in `artifact-hashes.json`. A CodeQL database runs to gigabytes
and is identical across a case's trials, so hashing it per trial would walk the
same files three times per gold case for a value that cannot have changed.
`--force` preprocessing refreshes the cache, so a rebuilt database is never
reported under a stale digest.

Builds require **Linux x86_64 with Docker**; ARVO images are amd64 and range
from roughly 2.7 GB to over 14 GB, so budget disk accordingly and consider
`--prune-images`, which deletes each image once its case is done.

### Build throughput

Build time is dominated by the project's own `build.sh`, and most run a serial
`make`. Measured on a 16-core host: libarchive takes about 3.5 minutes per
revision, ffmpeg about an hour. One case therefore occupies a single core while
the rest of the machine idles, and a several-hundred-case build is impractical
one at a time.

`--jobs N` builds N cases concurrently and is the main lever on total time.
Cases are independent; two that share a repository serialise only their git
fetch, not their builds. Budget disk for N images at once.

```bash
patchpoc-benchmark build --split gold --jobs 6 --prune-images
```

## Reusing preprocessing across trials

`patchpoc --artifacts-dir DIR` reads preprocessing artifacts from `DIR` and
writes only per-run state under `--output`. `DIR` is what the MCP containers
mount at `/data/output`, so several trials of one case share one expensive
preprocessing result while keeping separate checkpoints, audit logs, metrics,
and reports.

## Gold annotations

Gold cases carry an adjudicated annotation: two reviewers annotate
independently and disagreements are resolved by an adjudicator, all three of whom
are recorded. Each annotation names the changed invariant, root cause, affected
functions (as ELF symbol names), impact family, primary CWE, and the ancestor
CWEs that count as acceptable.

An adjudicated annotation overrides the oracle's own function attribution,
because two reviewers can attribute a change the line table alone misplaces — an
inlined body, for instance. Agreement between the two is reported as a
dataset-quality signal: sustained disagreement means the line map, the annotation
guidance, or both need review.
