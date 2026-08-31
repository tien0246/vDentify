# Final Plan — Closed-Loop Investigation Policy Optimization for VDentify

## 1. Goal

Improve VDentify's **Candidate Investigation policy** using replayable execution traces and structured human feedback, while preserving the existing deterministic evidence and validation boundaries.

The project does **not** initially build a reinforcement-learning platform.

The concrete goals are:

1. measure how stable the current LLM pipeline is;
2. make policy-dependent runs reproducible;
3. capture replayable candidate trajectories;
4. collect lightweight human feedback;
5. evaluate whether a modified investigation policy improves results beyond baseline run-to-run noise.

If the available data supports learning, the first optimization experiment will use **Path A: prompt/procedure/tool-policy optimization**.

Weight-level RL is future work unless substantially more training data becomes available.

---

# 2. Scope

## Optimize only

```text
Candidate Investigation
```

Specifically:

```text
analysis-procedure selection
tool selection
tool arguments/selectors
evidence acquisition strategy
stop decision
supported vs unresolved hypothesis behavior
```

## Keep deterministic

```text
preprocessing
BinDiff localization
compact evidence generation
investigation evidence binding
assessment evidence binding
provenance validation
deterministic gates
benchmark scoring
report reconciliation
```

## Do not add

```text
PlannerAgent
CriticAgent
RewardAgent
RL orchestrator
event bus
new database
generic plugin system
automatic policy promotion
```

---

# 3. Existing Analysis Boundary

The relevant runtime flow remains:

```text
before / after binaries
        ↓
preprocessing
        ↓
deterministic localization
        ↓
compact paired evidence
        ↓
Candidate Investigation
        ↓
bind investigation evidence
        ↓
CWE Classification
        ↓
bind assessment evidence
        ↓
deterministic gates
        ↓
CandidateAssessment
        ↓
report
```

Only Candidate Investigation is treated as an optimization target.

Classification remains separate because its failures must not be attributed to the investigation policy.

---

# Milestone A — Measurement + Reproducibility

Measurement and reproducibility work can proceed in parallel.

---

# 4. Baseline Variance Measurement

Do not immediately spend tokens producing many new runs.

First analyze the benchmark runs that already exist.

Use existing artifacts such as:

```text
scores-run*.jsonl
run1-vs-run2.txt
existing benchmark outputs
```

Only run additional seeds if the existing runs are insufficient to tighten the estimate.

## 4.1 Fixed primary evaluation

Pre-register:

```text
evaluation set:
    fixed 45 benchmark cases

primary metric:
    vulnerability detection over all 45 cases

non-completion:
    counted as failure
```

Do not compare policies using only the subset that happened to complete.

Always report:

```text
N total
N completed
N non-completed
N detected
```

## 4.2 Existing observed instability

Use the existing benchmark results as the initial noise estimate:

```text
CWE outcome:
    6 / 27 discordant cases
    ≈ 22%

Detection:
    2 / 45 cases flipped
    across existing repeated runs
```

These numbers establish that the pipeline is not deterministic even when the effective policy is unchanged.

## 4.3 Statistical decision rule

Use a paired comparison between baseline and candidate policy.

For the initial thesis evaluation, use the following pre-registered interpretation:

```text
primary paired test:
    case-level paired detection outcome

target evidence level:
    at least 30 discordant pairs
    with approximately 3:1 directionality
    before claiming a statistically meaningful improvement
```

With only 45 cases, this means:

```text
only a very large policy effect
can be established confidently
```

This limitation should be stated explicitly rather than hidden.

If the candidate policy produces too few discordant pairs:

```text
result = inconclusive
```

not:

```text
result = improved
```

## 4.4 Additional seeds

Additional seeds are optional.

Only run them if required to tighten uncertainty.

Do not assume a large multi-seed experiment from the start because evaluation is expensive.

---

# 5. Investigation Policy Identity

The investigation cache must depend on the **fully resolved investigation-agent configuration**.

Do not maintain a manual list of a few selected fields.

Conceptually:

```text
investigation_policy_digest =
    hash(
        candidate_analysis_contract
        +
        resolved investigation-agent config
    )
```

The resolved configuration naturally captures behavior-changing settings such as:

```text
model
temperature
reasoning effort
max tokens
context window
structured output mode
API flavor
response retry configuration
other resolved investigation-agent options
```

The important requirement is:

```text
hash the resolved config
rather than maintain a handwritten version list
```

---

# 6. Investigation Cache

Investigation cache compatibility becomes:

```text
candidate evidence
+
analysis contract
+
investigation_policy_digest
```

Expected behavior:

```text
same evidence + same policy
    → cache reusable

same evidence + different policy
    → cache miss
```

Only investigation policy identity is needed here.

---

# 7. Assessment Checkpoint Identity

A finalized assessment depends on:

```text
investigation policy
+
classifier policy
```

Therefore define:

```text
assessment_policy_digest =
    hash(
        investigation_policy_digest
        +
        fully resolved classifier config
    )
```

## Important implementation detail

Do **not** add policy identity to:

```text
compatible_evidence_digests
```

That field represents evidence compatibility and should keep that meaning.

Instead, add a separate checkpoint field:

```text
assessment_policy_digest
```

Checkpoint compatibility becomes conceptually:

```text
evidence compatible
AND
assessment_policy_digest matches
```

This prevents a classifier/model change from resurrecting an assessment generated by an older policy.

---

# Milestone B — Trajectory + Human Feedback

---

# 8. Candidate Trajectory Manifest

Do not create extra call-ID plumbing.

The existing audit records already contain join keys such as:

```text
run_id
candidate_id
stage
```

Therefore the trajectory manifest only needs:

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

Suggested file:

```text
trajectories.jsonl
```

The exporter reconstructs the detailed trajectory by filtering existing audit records using:

```text
run_id
+
candidate_id
+
stage
```

Do not copy arrays of:

```text
investigation_call_ids
tool_call_ids
classification_call_ids
```

into the manifest.

---

# 9. Replayable Trajectory

A replayable trajectory must allow reconstruction of the observable interaction:

```text
request/messages presented to the model
tool schemas
tool calls
tool arguments
tool outputs
model responses
analysis procedure content
resolved policy configuration
```

Do not rely only on hashes.

Reuse the existing audit records rather than duplicating payloads.

---

# 10. Archive Analysis Procedures

The contract digest detects procedure changes but cannot reconstruct historical procedure content.

Archive the small procedure files used by the run.

For example:

```text
run/
    policy-snapshot/
        investigation-config.json
        classifier-config.json
        analysis-procedures/
```

This makes historical trajectories reproducible.

---

# 11. Exclude Reasoning Traces

Existing audit output may contain reasoning traces.

The trajectory/training exporter must explicitly remove them.

Export only:

```text
observable model input
observable tool actions
observable tool results
typed model output
```

Do not make hidden reasoning part of the learning contract.

For the current hosted-model Path A this is sufficient.

If future weight-level training requires a different data format, that becomes a separate future concern.

---

# 12. Corpus Scope

For the current project:

```text
learning/analysis corpus
=
benchmark runs only
```

The benchmark consists of public open-source software, so no additional production-data governance subsystem is required.

If production/customer runs are used in the future, retention and consent rules must be defined at that time.

---

# 13. Failure Attribution

Add one small pipeline-derived field:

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
    → investigation

classifier produces no valid finding
    → classification

deterministic invariant rejects assessment
    → deterministic_validation

required evidence unavailable
    → pipeline
```

This field is computed by the pipeline.

Reviewers do not enter it manually.

Purpose:

```text
classifier failure
    !=
investigation failure

pipeline limitation
    !=
investigation failure
```

No credit-assignment framework is needed beyond this stage attribution.

---

# 14. Human Review

At the current dataset size, review every completed candidate.

Do not build:

```text
ReviewSelector
sampling policy
review prioritization
```

yet.

Review candidates from:

```text
SUPPORTED
REJECTED
INSUFFICIENT
reviewable AGENT_ERROR
```

---

# 15. Minimal Human Review Schema

Keep manual annotation small.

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

Investigation quality:

```text
correct
incorrect
insufficient
unlabelable
```

Everything already known by the pipeline should be filled automatically rather than manually duplicated.

---

# 16. Annotation Rubric

Define the rubric before reviewing the first candidate.

## correct

The investigation conclusion is adequately supported by the available evidence.

## incorrect

The investigation asserts a security-relevant conclusion that conflicts with or is unsupported by the available evidence.

## insufficient

A concrete proof obligation remains unresolved, so the conclusion cannot yet be accepted or rejected confidently.

## unlabelable

Available artifacts are insufficient for the reviewer to make a reliable judgment.

Use the same rubric throughout the annotation campaign.

---

# 17. Human Label Limitation

If the primary reviewer already knows benchmark ground truth, self-annotation is:

```text
diagnostic feedback
```

not:

```text
independent supervision
```

State this explicitly in evaluation.

Do not add an `oracle_blind` field that is always false.

Do not pretend self-review is an independent gold label.

---

# 18. Optional Second Reviewer

Do not require 20–30% double annotation by default.

Choose one of two explicit paths.

## If a second reviewer is available

Have the second reviewer independently annotate approximately:

```text
~20 candidates
```

Then report agreement as a limited reliability check.

## If no second reviewer is available

Do not report inter-annotator agreement.

State:

```text
human feedback was produced by a single reviewer
```

No unused agreement metric should remain in the plan.

---

# 19. No Scalar Reward

Do not create:

```text
R =
    correctness
  + CWE
  - token cost
  - tool cost
```

in this project phase.

Keep:

```text
structured trajectory
+
structured review
```

This is enough for Path A.

Hard deterministic violations remain pipeline outcomes, not tunable reward penalties.

---

# Milestone C — Decision + Path A Experiment

---

# 20. Readiness Decision

After Milestones A and B, make one explicit decision:

```text
Can the available data support
a meaningful policy optimization experiment?
```

Consider:

```text
trajectory count
project diversity
review quality
baseline variance
evaluation power
experiment cost
```

There is no automatic "pass → RL" transition.

---

# 21. Guaranteed Contribution

Regardless of whether optimization succeeds, the project contributes:

```text
1. measurement of VDentify run-to-run LLM variance;

2. policy-aware cache/checkpoint reproducibility;

3. replayable per-candidate investigation trajectories;

4. separation of investigation, classifier,
   deterministic-validation, and pipeline failures;

5. structured human diagnosis of investigation behavior.
```

A valid negative result is:

```text
the available 45-case benchmark
does not have sufficient power
to establish modest policy improvements
above observed LLM variance
```

This is an explicit result, not a failed phase.

---

# 22. Conditional Contribution — Path A

If the collected evidence supports an optimization experiment, modify the effective investigation policy.

Path A may change:

```text
analyst prompt
procedure guidance
tool-use guidance
stop criteria
procedure content
few-shot examples if justified
decoding parameters
```

Every variant receives a new:

```text
investigation_policy_digest
```

No model-weight training is required.

---

# 23. Path A Optimization

Use human feedback to identify recurring generic investigation failures.

Examples:

```text
stopping before proving callee semantics

treating call-edge presence as semantic evidence

repeating equivalent evidence requests

failing to inspect body evidence when required

leaving a proof obligation implicit
```

Update generic policy/procedure guidance.

Do not add benchmark-specific rules such as:

```text
for function X,
call tool Y,
then classify as CWE-Z
```

The optimized policy must remain generic.

---

# 24. Controlled Evaluation

Compare:

```text
baseline policy
vs.
candidate Path A policy
```

over the same fixed 45 cases.

Primary metric:

```text
detection over all 45 cases
```

Non-completion:

```text
failure
```

Always report:

```text
45 total
completed
non-completed
detected
missed
```

Secondary metrics:

```text
CWE exact/family outcome
agent_error
pipeline_limitation
tool calls
tokens
elapsed time
```

---

# 25. Result Interpretation

Use paired case outcomes.

Do not claim improvement solely because:

```text
candidate score > baseline score
```

A strong positive claim requires enough paired discordance to overcome observed variance.

Pre-registered target:

```text
≥30 discordant pairs
with approximately 3:1 direction
```

If the 45-case benchmark cannot produce enough evidence:

```text
report the result as inconclusive
```

and report the observed effect size.

A large practical improvement may still be discussed descriptively, but it must be distinguished from a statistically supported claim.

---

# 26. No Automatic Promotion

There is no:

```text
deploy_if_score_improves()
```

The thesis experiment ends with:

```text
baseline
vs.
candidate policy
vs.
statistical/effect-size analysis
```

Policy adoption is a manual engineering decision.

---

# 27. Deferred Work

The following are explicitly future work:

```text
weight-level SFT
DPO / preference fine-tuning
offline reinforcement learning
online reinforcement learning
automatic policy promotion
learned candidate localization
learned CWE classification
interactive HITL
human-triggered MCP/IDA rerun
multi-round human-agent review
```

If a future dataset contains substantially more independent labeled cases and a trainable model is available, the replayable trajectories produced by this work can support these methods.

---

# 28. Minimal Artifacts

Only add what is required:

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

No:

```text
rewards.jsonl
trajectory database
review service
RL service
```

at this stage.

---

# 29. Implementation Milestones

## Milestone A — Measurement + Reproducibility

Do in parallel:

```text
analyze existing repeated benchmark runs
measure baseline variance
fix evaluation protocol
define statistical threshold

implement investigation_policy_digest
implement assessment_policy_digest
fix investigation cache compatibility
fix checkpoint compatibility
snapshot resolved policy config
```

Deliverable:

```text
reproducible policy-aware runs
+
baseline variance analysis
```

---

## Milestone B — Trajectory + Human Feedback

Implement:

```text
minimal trajectories.jsonl manifest

join existing audit by:
    run_id
    candidate_id
    stage

archive analysis procedures

explicitly exclude reasoning from exporter

add failure_stage

generate review queue

review all completed candidates

store minimal review decisions
```

Optional:

```text
second reviewer for ~20 candidates
```

Deliverable:

```text
replayable candidate dataset
+
human diagnostic labels
```

---

## Milestone C — Decision + Experiment

First decide:

```text
Is the collected evidence sufficient
for a meaningful policy experiment?
```

If no:

```text
report readiness/variance result
and stop
```

If yes:

```text
derive generic investigation improvements
from human feedback

create Path A candidate policy

evaluate baseline vs candidate policy
on fixed 45 cases

apply pre-registered paired analysis
```

Deliverable:

```text
either:

evidence-backed Path A improvement

or:

quantified negative/inconclusive result
showing benchmark/evaluation limitations
```

Both are valid outcomes.

---

# 30. Final Architecture

```text
                     VDentify

before / after binary
        ↓
deterministic preprocessing
        ↓
deterministic localization
        ↓
compact evidence
        ↓
Candidate Investigation
        │
        │ policy digest
        │
        ├──────────────→ existing audit
        │                    │
        ↓                    │
investigation binding        │
        ↓                    │
CWE classifier               │
        ↓                    │
assessment binding           │
        ↓                    │
deterministic gates          │
        ↓                    │
CandidateAssessment          │
        │                    │
        ↓                    │
report                       │
                             │
                             ▼
                    trajectory manifest
                             │
                             ▼
                       human review
                             │
                             ▼
                   recurring failure patterns
                             │
                             ▼
                     Path A policy update
                             │
                             ▼
                  controlled paired evaluation
```

---

# Final Scope

Implement now:

```text
baseline variance measurement
+
investigation policy digest
+
classifier-aware checkpoint digest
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
reward model
RL trainer
RL agents
automatic promotion
interactive HITL
production data governance
complex annotation infrastructure
```

The project remains compatible with future reinforcement learning, but does not build that infrastructure before the current data demonstrates a need for it.
