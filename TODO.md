# TODO — Closed-Loop Investigation Policy Optimization

## Scope

Implement only the minimum required to:

1. measure current run-to-run variance;
2. make policy-dependent runs reproducible;
3. capture replayable candidate trajectories;
4. collect lightweight human feedback;
5. run one controlled Path A investigation-policy experiment.

Do **not** build an RL platform in this phase.

---

# Architecture Constraints

## Keep deterministic

Do not make these components learnable:

- preprocessing
- BinDiff candidate localization
- compact paired evidence generation
- investigation evidence binding
- assessment evidence binding
- provenance validation
- deterministic candidate gates
- benchmark scoring
- final report reconciliation

## Optimization target

Only optimize the Candidate Investigation policy:

- analysis-procedure selection
- BinQL tool selection
- tool arguments/selectors
- evidence acquisition strategy
- stop decision
- supported vs unresolved hypothesis behavior

## Do not add

- PlannerAgent
- CriticAgent
- RewardAgent
- RL orchestrator
- new event bus
- new database
- generic plugin framework
- automatic policy promotion
- interactive HITL
- human-triggered MCP/IDA rerun
- scalar reward model

---

# Milestone A — Measurement + Reproducibility

Measurement and reproducibility work can run in parallel.

## A1. Analyze existing repeated benchmark runs

Start from existing benchmark artifacts before generating more runs.

- [ ] Parse existing `scores-run*.jsonl`.
- [ ] Parse existing run-to-run comparison artifacts.
- [ ] Compute fixed-case detection outcomes.
- [ ] Compute completion / non-completion counts.
- [ ] Compute run-to-run detection flips.
- [ ] Compute run-to-run CWE outcome discordance where available.
- [ ] Record agent-error and pipeline-limitation counts if available.
- [ ] Record token/tool/time cost from existing artifacts if available.

Do not immediately spend tokens on additional seeds.

Only add new repeated runs if the existing data is insufficient to tighten the estimate.

## A2. Fix the evaluation protocol

Pre-register the evaluation rules before testing a new policy.

Use:

```text
evaluation set:
    fixed 45 benchmark cases

primary metric:
    vulnerability detection over all 45 cases

non-completion:
    counted as failure
```

Always report:

```text
N total
N completed
N non-completed
N detected
N missed
```

Do not compare policies only on the subset that completed.

## A3. Record the current noise estimate

Use the currently observed baseline as the initial reference:

```text
CWE outcome:
    6 / 27 discordant cases
    ≈ 22%

Detection:
    2 / 45 cases flipped
    across existing repeated runs
```

- [ ] Store these values in the evaluation analysis.
- [ ] Clearly distinguish baseline noise from policy improvement.

## A4. Fix the paired decision rule

Use paired case-level detection results.

Pre-register:

```text
target evidence:
    >= 30 discordant pairs
    with approximately 3:1 directionality
    before claiming a statistically meaningful improvement
```

With 45 cases:

```text
only a very large effect
can be established confidently
```

If there are too few discordant pairs:

```text
result = inconclusive
```

Do not convert an inconclusive result into an improvement claim.

## A5. Additional seeds only if justified

- [ ] Estimate whether more seeds materially improve confidence.
- [ ] Estimate token/runtime cost before running them.
- [ ] Run additional seeds only if needed.

---

# A6. Add investigation policy identity

Hash the **fully resolved investigation-agent configuration**.

Do not manually maintain a short list of policy fields.

Conceptually:

```text
investigation_policy_digest =
    hash(
        candidate_analysis_contract
        +
        resolved investigation-agent config
    )
```

The resolved config should naturally capture behavior-changing settings such as:

- model
- temperature
- reasoning effort
- max tokens
- context window
- structured output mode
- API flavor
- retry-related configuration
- other resolved investigation-agent settings

Tasks:

- [ ] Add resolved investigation-agent config serialization.
- [ ] Make serialization stable/deterministic.
- [ ] Compute `investigation_policy_digest`.
- [ ] Persist the digest in relevant run/candidate state.
- [ ] Snapshot the resolved investigation config into the run directory.

Do not introduce a handwritten policy version field.

## A7. Make investigation cache policy-aware

Investigation cache compatibility must depend on:

```text
candidate evidence
+
analysis contract
+
investigation_policy_digest
```

Tests:

- [ ] same evidence + same policy -> cache hit
- [ ] same evidence + different investigation policy -> cache miss

## A8. Add classifier-aware assessment identity

A finalized assessment depends on both investigation and classification.

Define:

```text
assessment_policy_digest =
    hash(
        investigation_policy_digest
        +
        resolved classifier config
    )
```

Tasks:

- [ ] Serialize the fully resolved classifier config.
- [ ] Compute `assessment_policy_digest`.
- [ ] Persist it in analysis/checkpoint state.
- [ ] Snapshot the resolved classifier config into the run directory.

## A9. Keep evidence compatibility semantics unchanged

Do **not** put policy identity into:

```text
compatible_evidence_digests
```

That field remains evidence-only.

Add a separate checkpoint field:

```text
assessment_policy_digest
```

Resume compatibility becomes:

```text
evidence compatible
AND
assessment_policy_digest matches
```

Tests:

- [ ] same evidence + same assessment policy -> resume allowed
- [ ] same evidence + changed investigation policy -> old assessment rejected
- [ ] same evidence + changed classifier policy -> old assessment rejected

## Milestone A deliverable

```text
baseline variance analysis
+
fixed evaluation protocol
+
policy-aware cache/checkpoint reproducibility
```

---

# Milestone B — Trajectory + Human Feedback

## B1. Add minimal candidate trajectory manifest

Do not add new call-ID plumbing.

Existing audit records already carry join keys such as:

```text
run_id
candidate_id
stage
```

Create one lightweight candidate record:

```json
{
  "run_id": "...",
  "candidate_id": "...",
  "evidence_digest": "...",
  "investigation_policy_digest": "...",
  "assessment_policy_digest": "...",
  "terminal_state": "SUPPORTED",
  "failure_stage": null,
  "metrics": {
    "tool_calls": 0,
    "tokens": 0,
    "elapsed_ms": 0
  }
}
```

Suggested output:

```text
trajectories.jsonl
```

Tasks:

- [ ] Emit one manifest record per finalized candidate.
- [ ] Use `run_id + candidate_id + stage` to recover detailed audit records.
- [ ] Do not copy arrays of LLM/tool call IDs into the manifest.
- [ ] Preserve existing audit as the source of detailed interaction payloads.

## B2. Make historical trajectories replayable

A retained run must allow reconstruction of:

- model request/messages
- visible tool schemas
- tool calls
- tool arguments
- tool results
- model responses
- loaded analysis-procedure content
- resolved investigation/classifier configuration

Do not rely only on hashes.

## B3. Archive analysis procedures

A digest detects procedure changes but cannot reconstruct old procedure text.

Add a small policy snapshot:

```text
run/
    policy-snapshot/
        investigation-config.json
        classifier-config.json
        analysis-procedures/
```

Tasks:

- [ ] Copy/archive the exact analysis-procedure text used by the run.
- [ ] Preserve enough metadata to identify the procedure version used.

## B4. Explicitly filter reasoning traces

Existing audit output may contain reasoning traces.

The learning/trajectory exporter must explicitly exclude them.

Export only observable interaction:

```text
model-visible input
tool action
tool result
typed model output
```

Tasks:

- [ ] Add reasoning-field filtering in exporter logic.
- [ ] Add a test showing reasoning content is not exported.

## B5. Corpus scope

For this project:

```text
learning / analysis corpus
=
benchmark runs only
```

No production-data governance subsystem is needed now.

Add only a short note:

```text
If production/customer runs are used later,
define retention and consent rules at that time.
```

---

# B6. Add stage-level failure attribution

Add one pipeline-derived field:

```text
failure_stage =
    investigation
    | classification
    | deterministic_validation
    | pipeline
    | null
```

Examples:

```text
investigation output failure
    -> investigation

classifier produces no valid finding
    -> classification

deterministic invariant rejects result
    -> deterministic_validation

required evidence unavailable
    -> pipeline
```

Tasks:

- [ ] Determine failure stage from existing pipeline state/diagnostics.
- [ ] Persist it in trajectory manifests.
- [ ] Keep `agent_error` vs `pipeline_limitation` semantics unchanged.
- [ ] Do not ask the reviewer to manually enter `failure_stage`.

Purpose:

```text
classifier failure != investigation failure
pipeline limitation != investigation failure
```

No additional credit-assignment framework.

---

# B7. Generate a review queue

At the current scale, review every completed candidate.

Do not build:

- ReviewSelector
- sampling policy
- prioritization logic

Include:

```text
SUPPORTED
REJECTED
INSUFFICIENT
reviewable AGENT_ERROR
```

Tasks:

- [ ] Generate `review-queue.json`.
- [ ] Include enough existing assessment/evidence references for manual review.
- [ ] Display pipeline-derived `failure_stage` to the reviewer.

## B8. Use a minimal human review schema

Manual fields only:

```json
{
  "candidate_id": "...",
  "assessment_digest": "...",
  "decision": "NEEDS_EVIDENCE",
  "investigation_quality": "insufficient",
  "reason_code": "callee_semantics_unproven",
  "note": "The callee semantics are not established from body evidence."
}
```

Required:

```text
candidate_id
assessment_digest
decision
investigation_quality
```

Optional:

```text
reason_code
note
```

Allowed decisions:

```text
ACCEPT
REJECT
NEEDS_EVIDENCE
```

Allowed investigation quality:

```text
correct
incorrect
insufficient
unlabelable
```

Tasks:

- [ ] Add validation for allowed decision values.
- [ ] Add validation for allowed investigation-quality values.
- [ ] Reject decisions whose `assessment_digest` no longer matches the current assessment.
- [ ] Write decisions to `review-decisions.json`.

Do not manually duplicate fields already known by the pipeline.

## B9. Define the annotation rubric before review

Use:

### correct

The investigation conclusion is adequately supported by the available evidence.

### incorrect

The investigation asserts a security-relevant conclusion that conflicts with or is unsupported by the available evidence.

### insufficient

A concrete proof obligation remains unresolved, so the conclusion cannot yet be accepted or rejected confidently.

### unlabelable

Available artifacts are insufficient for the reviewer to make a reliable judgment.

Tasks:

- [ ] Store the rubric with the review instructions.
- [ ] Keep the rubric unchanged during the initial annotation campaign.
- [ ] If changed later, version the rubric.

## B10. State the self-annotation limitation explicitly

If the primary reviewer already knows benchmark ground truth:

```text
human feedback = diagnostic feedback
```

not:

```text
independent gold supervision
```

Do not add an `oracle_blind` field if it will always be false.

## B11. Optional second reviewer

Choose explicitly.

### If a second reviewer is available

- [ ] Have them independently review approximately 20 candidates.
- [ ] Report agreement as a limited reliability check.

### If no second reviewer is available

- [ ] Do not report inter-annotator agreement.
- [ ] State that review was performed by one reviewer.

Do not leave an unused 20–30% double-annotation requirement in the plan.

## Milestone B deliverable

```text
replayable candidate trajectory dataset
+
stage-attributed failures
+
minimal human diagnostic labels
```

---

# Milestone C — Decision + Path A Experiment

## C1. Decide whether an optimization experiment is meaningful

Use:

- trajectory count
- project diversity
- review quality
- baseline variance
- evaluation power
- evaluation cost

Decision:

```text
insufficient evidence
    -> report readiness / variance result
       and stop optimization work

sufficient evidence
    -> run one Path A policy experiment
```

There is no automatic transition to RL.

---

# C2. Guaranteed contribution

Regardless of optimization outcome, report:

1. measured run-to-run LLM variance;
2. policy-aware cache/checkpoint reproducibility;
3. replayable per-candidate trajectories;
4. separation of investigation/classifier/validation/pipeline failures;
5. structured human diagnosis of investigation behavior.

A valid result is:

```text
the current 45-case benchmark
does not have sufficient power
to establish modest policy improvements
above observed LLM variance
```

This is a result, not a failed implementation phase.

---

# C3. Path A policy optimization

If the data supports an experiment, optimize the effective investigation policy.

Allowed changes:

- analyst prompt
- analysis-procedure guidance
- tool-use guidance
- stop criteria
- procedure content
- few-shot examples if justified
- decoding parameters

Every variant must produce a new:

```text
investigation_policy_digest
```

No model-weight training is required.

## C4. Derive only generic improvements

Use human feedback to find recurring investigation failures such as:

- stopping before proving callee semantics
- treating call-edge presence as semantic evidence
- repeating equivalent evidence requests
- failing to inspect body evidence where required
- leaving proof obligations implicit

Do not add benchmark-specific rules.

Bad:

```text
for function X:
    call tool Y
    classify as CWE-Z
```

Good:

```text
callee semantics must be supported by body evidence
before they are used as proof
```

## C5. Controlled baseline-vs-candidate evaluation

Evaluate:

```text
baseline policy
vs.
candidate Path A policy
```

on the same fixed 45 cases.

Primary metric:

```text
detection over all 45 cases
```

Non-completion:

```text
counted as failure
```

Always report:

- 45 total
- completed
- non-completed
- detected
- missed

Secondary metrics:

- exact/family CWE
- agent error
- pipeline limitation
- tool calls
- tokens
- elapsed time

## C6. Result interpretation

Use paired case-level outcomes.

Strong positive claim requires the pre-registered evidence target:

```text
>= 30 discordant pairs
with approximately 3:1 directionality
```

If the benchmark cannot provide enough paired evidence:

```text
result = inconclusive
```

Report the observed effect size descriptively.

Do not claim statistically supported improvement from a simple score increase.

## C7. No automatic promotion

Do not implement:

```text
deploy_if_score_improves()
```

The experiment ends with:

```text
baseline
vs.
candidate policy
vs.
paired/effect-size analysis
```

Policy adoption remains a manual engineering decision.

## Milestone C deliverable

Either:

```text
evidence-backed Path A improvement
```

or:

```text
quantified negative/inconclusive result
showing benchmark/evaluation limitations
```

Both are valid outcomes.

---

# Deferred Work

Do not implement now:

- scalar reward model
- weight-level SFT
- DPO / preference fine-tuning
- offline RL
- online RL
- automatic policy promotion
- learned candidate localization
- learned CWE classifier
- interactive HITL
- human-triggered MCP/IDA rerun
- multi-round human-agent review
- production-data governance subsystem

Future RL is allowed only when:

```text
substantially more independent labeled data
+
trainable model
+
held-out evaluation
+
adequate statistical power
```

are available.

---

# Minimal Artifacts

Add only:

```text
run/
    existing analysis artifacts
    existing audit/

    policy-snapshot/
        investigation-config.json
        classifier-config.json
        analysis-procedures/

    trajectories.jsonl
    review-queue.json
    review-decisions.json
```

Do not add:

```text
rewards.jsonl
trajectory database
review service
RL service
```

---

# Candidate State Machine

Keep existing terminal states:

```text
SUPPORTED
REJECTED
INSUFFICIENT
AGENT_ERROR
```

Do not add:

```text
WAITING_FOR_HUMAN
HUMAN_ACCEPTED
RETRAINING
RETRYING
```

Human review remains external metadata.

---

# Final Implementation Order

## Milestone A

- [ ] Analyze existing repeated benchmark runs.
- [ ] Fix evaluation protocol.
- [ ] Record baseline variance.
- [ ] Pre-register paired decision rule.
- [ ] Add `investigation_policy_digest`.
- [ ] Make investigation cache policy-aware.
- [ ] Add `assessment_policy_digest`.
- [ ] Make checkpoint/resume policy-aware.
- [ ] Snapshot resolved agent configs.

## Milestone B

- [ ] Add minimal `trajectories.jsonl`.
- [ ] Reconstruct details via existing audit keys.
- [ ] Archive analysis procedures.
- [ ] Explicitly strip reasoning from exported learning data.
- [ ] Add pipeline-derived `failure_stage`.
- [ ] Generate `review-queue.json`.
- [ ] Define annotation rubric.
- [ ] Review all completed candidates.
- [ ] Save minimal `review-decisions.json`.
- [ ] Optionally obtain a second reviewer for ~20 candidates.

## Milestone C

- [ ] Decide whether a Path A experiment is supported by the evidence.
- [ ] If not, report the quantified readiness/variance result.
- [ ] If yes, derive generic investigation-policy changes.
- [ ] Create one candidate Path A policy.
- [ ] Run controlled evaluation on the fixed 45 cases.
- [ ] Apply the pre-registered paired interpretation.
- [ ] Report positive, negative, or inconclusive result without auto-promotion.

---

# Final Scope

Implement now:

```text
baseline variance measurement
+
investigation policy digest
+
classifier-aware assessment digest
+
cache/checkpoint correctness
+
minimal trajectory manifest
+
procedure/config snapshot
+
failure-stage attribution
+
minimal human feedback
+
one controlled Path A experiment
```

Do not implement now:

```text
reward framework
RL trainer
RL agents
automatic promotion
interactive HITL
complex annotation infrastructure
```
