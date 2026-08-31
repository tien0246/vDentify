# TODO — Human-in-the-Loop + Closed-Loop Reinforcement Learning for VDentify

## Scope

Implement the minimum architecture required to support both:

1. **Closed-loop Reinforcement Learning**
2. **Human-in-the-Loop feedback**

Only the **Candidate Investigation** policy is trainable.

Keep the rest of VDentify deterministic.

---

# Architecture Constraints

## Trainable

Only:

```text
Candidate Investigation Agent
```

The learned policy may improve:

- analysis-procedure selection
- BinQL tool selection
- tool arguments/selectors
- evidence acquisition strategy
- stop decision
- supported vs unresolved hypothesis behavior

## Frozen / deterministic

Do not train:

- preprocessing
- BinDiff localization
- compact paired evidence generation
- investigation evidence binding
- CWE classifier initially
- assessment evidence binding
- provenance validation
- deterministic gates
- benchmark scoring
- report writer / reconciliation

## Do not add

- PlannerAgent
- CriticAgent
- RewardAgent
- custom RL orchestrator
- new event bus
- new database
- generic plugin architecture
- automatic production deployment
- interactive human tool approval
- multi-round human-agent dialogue

---

# Target Architecture

```text
Candidate / training scenario
        ↓
Candidate Investigation
CrewAI + ART-served trainable actor
        ↓
Existing Diff MCP / BinQL MCP
        ↓
CandidateInvestigation
        ↓
bind investigation evidence
        ↓
Frozen CWE classifier
        ↓
bind assessment evidence
        ↓
deterministic gates
        ↓
CandidateAssessment
        │
        ├─────────────→ automatic reward
        │
        └─────────────→ human review
                             ↓
                       human reward
        │                    │
        └──────────┬─────────┘
                   ↓
              ART trajectory
                   ↓
                  GRPO
                   ↓
                new LoRA
                   ↓
              next policy
                   ↓
              next rollout
```

---

# Milestone A — Baseline + Reproducibility

## A1. Analyze existing repeated benchmark runs

Use existing benchmark artifacts first.

- [ ] Parse existing `scores-run*.jsonl`.
- [ ] Parse existing run-to-run comparison artifacts.
- [ ] Compute detection outcome on the fixed 45-case benchmark.
- [ ] Compute completed/non-completed counts.
- [ ] Compute detection flips across repeated runs.
- [ ] Compute CWE discordance where available.
- [ ] Record `agent_error` and `pipeline_limitation` counts.
- [ ] Record token/tool/time cost if already available.
- [ ] Avoid new repeated runs unless existing data is insufficient.

## A2. Fix the evaluation protocol

Pre-register:

```text
evaluation set:
    fixed 45 benchmark cases

primary metric:
    vulnerability detection over all 45 cases

non-completion:
    count as failure
```

Always report:

- [ ] total cases
- [ ] completed
- [ ] non-completed
- [ ] detected
- [ ] missed

Do not compare only completed subsets.

## A3. Record baseline noise

Initial observed reference:

```text
CWE:
    6 / 27 discordant
    ≈ 22%

Detection:
    2 / 45 case flips
```

- [ ] Record these as baseline run-to-run instability.
- [ ] Separate pipeline noise from later policy effects.

## A4. Pre-register paired interpretation

Use paired case-level outcomes.

Initial strong-claim criterion:

```text
>= 30 discordant pairs
with approximately 3:1 directionality
```

- [ ] Treat insufficient paired evidence as `inconclusive`.
- [ ] Do not claim improvement from a simple aggregate score increase.

---

# A5. Add investigation policy digest

Hash the fully resolved investigation-agent configuration.

Conceptually:

```text
investigation_policy_digest =
    hash(
        candidate_analysis_contract
        +
        resolved investigation-agent config
    )
```

The resolved config should naturally include behavior-changing settings such as:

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

- [ ] Serialize resolved investigation-agent config deterministically.
- [ ] Compute `investigation_policy_digest`.
- [ ] Persist it in run/candidate state.
- [ ] Snapshot resolved investigation config.

Do not maintain a handwritten version list.

## A6. Make investigation cache policy-aware

Cache compatibility:

```text
candidate evidence
+
analysis contract
+
investigation_policy_digest
```

Tests:

- [ ] same evidence + same policy -> cache hit
- [ ] same evidence + different policy -> cache miss

## A7. Add assessment policy digest

A finalized assessment depends on:

```text
investigation policy
+
classifier policy
```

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

- [ ] Serialize resolved classifier config.
- [ ] Compute `assessment_policy_digest`.
- [ ] Persist it in checkpoint/analysis state.
- [ ] Snapshot resolved classifier config.

## A8. Keep evidence compatibility separate

Do not put policy identity into:

```text
compatible_evidence_digests
```

Add a separate checkpoint field:

```text
assessment_policy_digest
```

Resume condition:

```text
evidence compatible
AND
assessment_policy_digest matches
```

Tests:

- [ ] same evidence + same assessment policy -> resume allowed
- [ ] changed investigation policy -> old assessment rejected
- [ ] changed classifier policy -> old assessment rejected

## Milestone A deliverable

```text
baseline variance measurement
+
fixed evaluation protocol
+
policy-aware cache/checkpoint reproducibility
```

---

# Milestone B — Trajectory + Human-in-the-Loop

## B1. Add minimal trajectory manifest

Do not add extra call-ID plumbing.

Existing audit records already contain:

```text
run_id
candidate_id
stage
```

Create:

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

- [ ] Emit one record per finalized candidate.
- [ ] Reconstruct detailed interactions from audit using `run_id + candidate_id + stage`.
- [ ] Do not duplicate large tool/LLM payloads into the manifest.

## B2. Preserve replayable trajectory data

A historical trajectory must allow reconstruction of:

- model-visible messages
- tool schemas
- tool calls
- tool arguments
- tool results
- model responses
- loaded analysis-procedure content
- resolved policy configuration

Do not rely only on hashes.

## B3. Snapshot analysis procedures

Add:

```text
run/
    policy-snapshot/
        investigation-config.json
        classifier-config.json
        analysis-procedures/
```

Tasks:

- [ ] Archive exact procedure text used by the run.
- [ ] Preserve procedure identity/version metadata if already available.

## B4. Strip reasoning traces

Existing audit may contain private model reasoning.

The RL exporter must explicitly remove it.

Export only:

```text
observable model input
observable action
observable tool/environment result
typed final output
```

Tests:

- [ ] exported RL trajectory contains no reasoning fields/content

## B5. Corpus scope

For this project:

```text
training/evaluation corpus
=
benchmark runs only
```

No production-data governance subsystem now.

If production/customer runs are used later, define retention/consent then.

---

# B6. Add failure-stage attribution

Add pipeline-derived:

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
analyst output failure
    -> investigation

classifier produces no valid finding
    -> classification

gate rejects invalid result
    -> deterministic_validation

required evidence unavailable
    -> pipeline
```

Tasks:

- [ ] Derive `failure_stage` from existing state/diagnostics.
- [ ] Persist it in `trajectories.jsonl`.
- [ ] Preserve existing `agent_error` vs `pipeline_limitation` semantics.

Do not ask humans to enter `failure_stage`.

---

# B7. Generate human review queue

At the current scale, review all completed candidates.

Include:

```text
SUPPORTED
REJECTED
INSUFFICIENT
reviewable AGENT_ERROR
```

Do not build sampling/prioritization yet.

Tasks:

- [ ] Generate `review-queue.json`.
- [ ] Include candidate assessment and relevant evidence references.
- [ ] Show pipeline-derived `failure_stage`.

## B8. Minimal review schema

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

Allowed `decision`:

```text
ACCEPT
REJECT
NEEDS_EVIDENCE
```

Allowed `investigation_quality`:

```text
correct
incorrect
insufficient
unlabelable
```

Tasks:

- [ ] Validate allowed decision values.
- [ ] Validate investigation-quality values.
- [ ] Reject stale decisions whose `assessment_digest` no longer matches.
- [ ] Save to `review-decisions.json`.

## B9. Annotation rubric

Use the same rubric for all reviewed candidates.

### correct

Investigation conclusion is adequately supported by available evidence.

### incorrect

Investigation conclusion conflicts with evidence or relies on unsupported security-relevant claims.

### insufficient

A concrete proof obligation remains unresolved.

### unlabelable

Available artifacts do not allow reliable judgment.

Tasks:

- [ ] Store rubric with review instructions.
- [ ] Keep rubric stable during the initial review campaign.

## B10. Human feedback role

If the reviewer already knows benchmark ground truth:

```text
human feedback = diagnostic feedback
```

not independent gold supervision.

That is acceptable for HITL because the feedback still affects the next learned policy.

## Milestone B deliverable

```text
replayable candidate trajectories
+
failure attribution
+
human feedback labels
```

---

# Milestone C — Closed-Loop Reinforcement Learning

## C1. Integrate ART

Use:

```text
ART — Agent Reinforcement Trainer
```

for RL training.

Keep:

- CrewAI
- CandidatePipeline
- existing MCP servers
- deterministic validators
- frozen classifier

ART handles:

- rollout grouping
- trajectories
- GRPO
- LoRA training
- policy checkpointing/loading

Tasks:

- [ ] Add ART as training dependency.
- [ ] Add training-only configuration for ART endpoint/backend.
- [ ] Keep normal production/non-training path unchanged.

## C2. Use a trainable actor only for investigation

Architecture:

```text
Candidate Investigation
    -> trainable open-weight actor via ART

CWE classifier
    -> frozen existing model
```

Tasks:

- [ ] Select a vLLM/HF-compatible actor model.
- [ ] Route investigation-agent inference to ART during training.
- [ ] Keep classifier route unchanged.
- [ ] Ensure policy digest captures ART actor/checkpoint identity.

## C3. Define one candidate investigation as one RL episode

Episode:

```text
start:
    compact candidate evidence

actions:
    load procedure
    call tool
    call another tool
    finalize

observations:
    MCP/tool results

terminal:
    CandidateInvestigation
    +
    CandidateAssessment
```

Do not train on the entire binary run as one episode.

## C4. Prepare training scenarios

Do not train only on vulnerability-positive scenarios.

Need:

```text
verified positive scenarios
+
verified negative scenarios
```

Tasks:

- [ ] Identify usable positive training scenarios.
- [ ] Add/construct verified negative scenarios.
- [ ] Keep ambiguous/unlabelable scenarios out of correctness reward.
- [ ] Split train/evaluation by project.

Do not treat:

```text
not patched
```

as verified benign automatically.

---

# C5. Automatic reward

Start simple.

For verified scenarios:

```text
correct disposition
    +1

incorrect disposition
    -1

unlabelable
    0 / excluded

pipeline limitation
    0 / excluded
```

Tasks:

- [ ] Implement deterministic automatic reward adapter.
- [ ] Keep reward based on verified scenario outcome.
- [ ] Do not reward report quality.
- [ ] Do not initially reward token/tool efficiency.
- [ ] Do not mix classifier-originated failures into investigation reward.

## C6. Human reward

Map human review to an explicit second reward signal.

Initial mapping:

```text
ACCEPT
    +1

NEEDS_EVIDENCE
     0

REJECT
    -1
```

and:

```text
correct
    +1

insufficient
     0

incorrect
    -1

unlabelable
    excluded
```

Tasks:

- [ ] Convert reviewed candidate decision to `R_human`.
- [ ] Keep raw human decision alongside derived reward.
- [ ] Exclude unlabelable cases.

## C7. Combined reward

Keep both components visible:

```text
R_auto
R_human
```

For ART training derive:

```text
R_final =
    R_auto + lambda * R_human
```

Tasks:

- [ ] Choose one fixed `lambda` before final evaluation.
- [ ] Do not tune `lambda` on held-out evaluation projects.
- [ ] Log `R_auto`, `R_human`, and `R_final` separately.

Avoid many reward terms.

## C8. Hard constraints remain hard

Do not reward-shape:

- provenance violations
- evidence ownership violations
- candidate-scope violations
- schema violations
- taxonomy validity violations
- supported/unresolved consistency violations

These remain deterministic gates.

Invalid security/provenance trajectories should be marked/excluded rather than treated as mildly negative.

---

# C9. Implement ART rollout → GRPO loop

Training loop:

```text
current LoRA
    ↓
rollout scenario K times
    ↓
existing CandidatePipeline + MCP
    ↓
CandidateAssessment
    ↓
R_auto + R_human
    ↓
ART TrajectoryGroup
    ↓
GRPO update
    ↓
new LoRA
    ↓
next iteration
```

Tasks:

- [ ] Convert VDentify candidate rollout to ART trajectory format.
- [ ] Group multiple rollouts of the same scenario.
- [ ] Attach `R_final`.
- [ ] Run ART GRPO.
- [ ] Save/load next LoRA/checkpoint.
- [ ] Update investigation policy digest for new policy.
- [ ] Repeat for configured iterations.

Do not implement GRPO manually.

## C10. Human review frequency

For the thesis-sized initial run:

```text
review all relevant training candidate outputs
```

Do not build adaptive review sampling yet.

If rollout volume later becomes impractical, optimize review frequency as future work.

## Milestone C deliverable

```text
working closed loop:

rollout
→ automatic + human reward
→ ART GRPO
→ new investigation policy
→ next rollout
```

This is the required:

```text
Closed-loop Reinforcement Learning
+
Human-in-the-Loop
```

---

# Milestone D — Evaluation

## D1. Compare three conditions

Minimum ablation:

```text
A. Baseline investigation policy

B. Closed-loop RL
   automatic reward only

C. Closed-loop RL
   automatic reward + human feedback
```

Interpretation:

```text
B > A
    -> evidence for RL contribution

C > B
    -> evidence for HITL contribution
```

If differences are within baseline noise:

```text
result = inconclusive
```

## D2. Use held-out projects

- [ ] Train and evaluate on different projects.
- [ ] Do not split vulnerabilities from the same project across train/test.
- [ ] Keep evaluation set fixed across A/B/C.

## D3. Evaluation metrics

Primary:

```text
vulnerability detection over fixed held-out cases
```

Non-completion:

```text
failure
```

Always report:

- [ ] total
- [ ] completed
- [ ] non-completed
- [ ] detected
- [ ] missed

Secondary:

- [ ] exact CWE
- [ ] CWE family
- [ ] agent_error
- [ ] pipeline_limitation
- [ ] tool calls
- [ ] tokens
- [ ] elapsed time

## D4. Apply paired interpretation

- [ ] Compare case-level outcomes.
- [ ] Use the pre-registered discordance criterion.
- [ ] Report observed effect size.
- [ ] Report inconclusive result when statistical evidence is insufficient.

## D5. No automatic deployment

Do not implement:

```text
if score improves:
    deploy()
```

Policy adoption remains manual.

## Milestone D deliverable

```text
Baseline
vs.
automatic-reward RL
vs.
automatic + HITL RL
```

with fixed held-out evaluation.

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

ART owns its own checkpoint/training artifacts.

Do not add:

```text
custom RL database
reward service
review service
policy service
event bus
```

---

# Candidate State Machine

Keep:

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

Human review remains external metadata used by the learning loop.

---

# Final Implementation Order

## Milestone A — Baseline + Reproducibility

- [ ] Analyze existing repeated runs.
- [ ] Fix evaluation protocol.
- [ ] Record baseline variance.
- [ ] Pre-register paired interpretation.
- [ ] Add `investigation_policy_digest`.
- [ ] Make investigation cache policy-aware.
- [ ] Add `assessment_policy_digest`.
- [ ] Make checkpoint/resume policy-aware.
- [ ] Snapshot resolved configs.

## Milestone B — Trajectory + HITL

- [ ] Add minimal `trajectories.jsonl`.
- [ ] Reconstruct detailed trajectory from existing audit.
- [ ] Archive analysis procedures.
- [ ] Strip reasoning traces from RL export.
- [ ] Add `failure_stage`.
- [ ] Generate `review-queue.json`.
- [ ] Review completed candidates.
- [ ] Save `review-decisions.json`.

## Milestone C — Closed-loop RL

- [ ] Integrate ART.
- [ ] Route only Candidate Investigation to trainable ART actor.
- [ ] Keep classifier frozen.
- [ ] Prepare verified positive training scenarios.
- [ ] Prepare verified negative training scenarios.
- [ ] Implement automatic reward.
- [ ] Implement human reward.
- [ ] Combine rewards with fixed `lambda`.
- [ ] Convert candidate rollouts to ART trajectories.
- [ ] Run GRPO.
- [ ] Produce new LoRA policy.
- [ ] Repeat rollout → reward → update.

## Milestone D — Evaluation

- [ ] Evaluate baseline.
- [ ] Evaluate automatic-reward RL.
- [ ] Evaluate automatic + human-feedback RL.
- [ ] Use held-out projects.
- [ ] Use fixed case set.
- [ ] Count non-completion as failure.
- [ ] Apply paired evaluation.
- [ ] Report effect size and uncertainty.
- [ ] Do not auto-deploy.

---

# Deferred Work

Do not implement now:

- human choosing tools during rollout
- human-triggered MCP/IDA rerun
- multi-round human-agent dialogue
- RL for CWE classifier
- RL for report writer
- learned candidate localization
- automatic deployment
- complex reward model
- LLM-as-judge security correctness reward
- custom distributed RL infrastructure beyond ART

---

# Final Scope

Implement:

```text
existing VDentify
+
policy-aware reproducibility
+
replayable investigation trajectories
+
Human-in-the-Loop review
+
automatic reward
+
human reward
+
ART GRPO closed loop
+
trainable Candidate Investigation actor
+
controlled A/B/C evaluation
```

Do not implement a new RL framework.

ART provides the RL machinery.

VDentify only provides:

```text
environment
rollout
assessment
automatic reward
human feedback
```
