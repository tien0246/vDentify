# Final Plan — Human-in-the-Loop + Closed-Loop Reinforcement Learning for VDentify

## 1. Goal

Extend VDentify with two connected feedback loops:

1. **Closed-loop Reinforcement Learning**

   * improve the Candidate Investigation policy from repeated rollouts and rewards;

2. **Human-in-the-Loop**

   * review candidate investigations;
   * identify incorrect or insufficient reasoning/evidence;
   * feed structured human feedback back into the learning loop.

The implementation must remain minimal and preserve the current deterministic evidence/provenance architecture.

---

# 2. Optimization Boundary

Only the following component is trainable:

```text
Candidate Investigation Agent
```

The RL policy learns:

```text
which analysis procedure to load
which BinQL tool to call
which arguments/selectors to use
what evidence to inspect next
when enough evidence has been collected
when to stop
supported vs unresolved hypothesis behavior
```

Do not train:

```text
preprocessing
BinDiff localization
compact evidence generation
evidence binding
CWE classifier initially
deterministic gates
report writer
```

The classifier should initially remain frozen so investigation and classification failures remain separable.

---

# 3. Final Architecture

```text
                    TRAINING / ANALYSIS LOOP

          Candidate / analysis scenario
                     │
                     ▼
          Candidate Investigation
          CrewAI + trainable actor
                     │
                     ▼
             Existing MCP tools
          Diff MCP / BinQL MCP
                     │
                     ▼
          CandidateInvestigation
                     │
                     ▼
        investigation evidence binding
                     │
                     ▼
           frozen CWE classifier
                     │
                     ▼
          assessment evidence binding
                     │
                     ▼
           deterministic gates
                     │
                     ▼
             CandidateAssessment
                     │
             ┌───────┴─────────┐
             │                 │
             ▼                 ▼
      automatic verifier     HUMAN
      benchmark/oracle       review
             │                 │
             │                 ▼
             │          ACCEPT / REJECT /
             │          NEEDS_EVIDENCE
             │                 │
             └───────┬─────────┘
                     ▼
               final reward
                     │
                     ▼
                trajectory
                     │
                     ▼
              RL optimization
                  GRPO
                     │
                     ▼
                new LoRA
                     │
                     ▼
              next policy πn+1
                     │
                     └───────────────┐
                                     │
                                     ▼
                                next rollout
```

This provides both required loops:

```text
Agent → Environment → Reward → RL Update → Agent
```

and:

```text
Agent → Human Review → Human Feedback → RL Update → Agent
```

---

# 4. Framework Choice

Use:

```text
ART — Agent Reinforcement Trainer
```

for the RL layer.

Keep:

```text
CrewAI
existing CandidatePipeline
existing MCP servers
existing deterministic validators
```

ART should not replace the current application architecture.

Integration boundary:

```text
CrewAI Candidate Analyst
        │
        │ OpenAI-compatible inference
        ▼
ART-served trainable actor
        │
        ▼
existing MCP tools
```

ART handles:

```text
rollouts
trajectory groups
GRPO
LoRA training
policy checkpoint/version
next-policy inference
```

VDentify remains responsible for:

```text
environment
candidate state
tools
assessment
automatic reward
human feedback
```

---

# 5. Actor Model

Only the Candidate Investigation agent needs a trainable model.

Example architecture:

```text
Investigation:
    open-weight model
    served/trained through ART

Classifier:
    existing hosted/frozen model

Report writer:
    existing hosted/frozen model
```

For example:

```text
Candidate Investigation
        ↓
Qwen / Llama / other vLLM-compatible actor
        ↓
ART LoRA training
```

Do not require the entire VDentify pipeline to migrate away from its existing hosted models.

---

# Milestone A — Reproducibility + Baseline

## 6. Measure Existing Variance

First analyze existing repeated benchmark runs.

Use the fixed benchmark:

```text
45 cases
```

Primary metric:

```text
detection over all 45 cases
```

Non-completion:

```text
count as failure
```

Always report:

```text
N total
N completed
N non-completed
N detected
N missed
```

Use existing repeated runs before spending tokens on new seeds.

Current observations already show non-zero run-to-run instability, so future RL improvement must be compared against that baseline noise.

---

# 7. Pre-Registered Evaluation Rule

Use paired case-level evaluation.

Initial rule:

```text
>= 30 discordant pairs
with approximately 3:1 directionality
```

before making a strong statistically supported improvement claim.

With only 45 cases, only very large effects may be provable.

If evidence is weaker:

```text
result = inconclusive
```

rather than claiming improvement.

---

# 8. Investigation Policy Digest

Cache identity must include the full effective investigation policy.

Compute:

```text
investigation_policy_digest =
    hash(
        candidate analysis contract
        +
        fully resolved investigation-agent config
    )
```

Hash the resolved configuration rather than maintaining a manual field list.

This naturally captures settings such as:

```text
model
temperature
reasoning effort
max tokens
context window
structured output mode
API flavor
retry behavior
```

The codebase already resolves model and temperature per agent, so policy identity must specifically use the investigation agent's effective configuration.

---

# 9. Investigation Cache

Investigation cache compatibility:

```text
candidate evidence
+
candidate analysis contract
+
investigation_policy_digest
```

Therefore:

```text
π1 result
```

must never be silently reused when evaluating:

```text
π2
```

---

# 10. Assessment Policy Digest

The final assessment depends on:

```text
investigation
+
classification
```

Create:

```text
assessment_policy_digest =
    hash(
        investigation_policy_digest
        +
        resolved classifier config
    )
```

Add it as a separate checkpoint field.

Do not insert policy identity into:

```text
compatible_evidence_digests
```

because that field should remain evidence-only. The earlier code review specifically identified this separation as necessary.

---

# Milestone B — Trajectory + Human-in-the-Loop

## 11. Minimal Trajectory Manifest

Reuse the existing audit infrastructure.

Audit records already carry:

```text
run_id
candidate_id
stage
```

so do not create new arrays of tool/LLM call IDs.

Minimal record:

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

Detailed trajectory reconstruction uses:

```text
run_id + candidate_id + stage
```

against the existing audit log.

The audit implementation already contains sufficient scope information for this join, so additional call-ID plumbing is unnecessary.

---

# 12. Replayable Trajectory

A trajectory must reconstruct the observable agent interaction:

```text
model input/messages
tool schema
tool call
tool arguments
tool observation
procedure content
typed investigation result
```

Do not use observation hashes as the only training data.

---

# 13. Archive Policy Snapshot

For every RL run:

```text
run/
    policy-snapshot/
        investigation-config.json
        classifier-config.json
        analysis-procedures/
```

Archive procedure text because a digest can detect a change but cannot reproduce historical procedure content.

---

# 14. Exclude Reasoning Traces

Existing audit may contain private model reasoning.

The RL exporter must explicitly remove reasoning traces.

Training data includes only:

```text
observable state
observable action
observable environment response
typed final output
```

---

# 15. Failure Attribution

Add:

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
malformed analyst result
    → investigation

classifier produces no finding
    → classification

gate rejects invalid evidence
    → deterministic_validation

evidence unavailable from infrastructure
    → pipeline
```

Purpose:

```text
classification failure
    !=
investigation failure

pipeline limitation
    !=
investigation failure
```

This prevents incorrect RL credit assignment.

---

# 16. Human-in-the-Loop Placement

Human review happens **after CandidateAssessment**.

Do not insert humans into:

```text
tool selection
tool arguments
MCP calls
per-step agent execution
```

Flow:

```text
CandidateAssessment
        ↓
Human Review
        ↓
structured human feedback
        ↓
reward / trajectory label
        ↓
RL training
```

This is real Human-in-the-Loop because human decisions influence the next learned policy.

It does not block the analysis worker.

---

# 17. Review Scope

At the current dataset size, review every completed candidate.

Review:

```text
SUPPORTED
REJECTED
INSUFFICIENT
reviewable AGENT_ERROR
```

Do not build:

```text
ReviewSelector
sampling policy
review prioritizer
```

yet.

---

# 18. Minimal Human Review Schema

Manual review fields:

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

Quality:

```text
correct
incorrect
insufficient
unlabelable
```

Everything already known by the pipeline should be filled automatically.

---

# 19. Human Review Rubric

## ACCEPT / correct

The investigation conclusion is adequately supported by the available evidence.

## REJECT / incorrect

The investigation conclusion conflicts with the available evidence or relies on an unsupported security-relevant claim.

## NEEDS_EVIDENCE / insufficient

A concrete proof obligation remains unresolved.

## unlabelable

The available artifacts do not allow a reliable judgment.

Human feedback should describe generic proof gaps.

Good:

```text
callee semantics are not established from body evidence
```

Bad:

```text
call get_pseudocode(0x401234)
and report CWE-416
```

Do not encode benchmark-specific answers.

---

# 20. Human Review Role

If the primary reviewer already knows benchmark ground truth, human labels must be described as:

```text
diagnostic human feedback
```

not independent ground truth.

That is acceptable for HITL.

The objective is to inject human judgment about:

```text
evidence sufficiency
investigation correctness
proof gaps
```

into policy improvement.

---

# Milestone C — Closed-Loop RL

## 21. Training Data Requirement

Do not train only on vulnerability-positive scenarios.

The current benchmark is heavily vulnerability-oriented.

Before claiming a meaningful RL result, add or construct:

```text
verified positive training scenarios
+
verified negative training scenarios
```

Otherwise the actor may learn:

```text
SUPPORTED is usually rewarded
```

rather than learning vulnerability analysis.

Split training/evaluation by project.

Do not train and evaluate on vulnerabilities from the same project family.

---

# 22. RL Episode

One Candidate Investigation is one episode.

```text
Episode start:
    compact candidate evidence

Actions:
    load procedure
    call tool
    call another tool
    finalize

Observations:
    MCP/tool results

Terminal:
    CandidateInvestigation
    +
    deterministic CandidateAssessment
```

Do not include the entire binary analysis run as one episode.

---

# 23. Automatic Reward

Start with the simplest automatic correctness reward possible.

For verified training scenarios:

```text
correct disposition
    +1

incorrect disposition
    -1

unlabelable / pipeline limitation
     0
```

Do not initially reward:

```text
verbosity
confidence
number of findings
report quality
token count
tool count
```

---

# 24. Human Reward

Human feedback becomes a second reward signal.

Initial ordinal mapping:

```text
ACCEPT
    +1

NEEDS_EVIDENCE
     0

REJECT
    -1
```

For `investigation_quality`:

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

Do not tune many reward weights initially.

---

# 25. Combined Reward

Use two explicit signals:

```text
R_auto
R_human
```

Do not hide them immediately inside one opaque score.

For ART training, derive:

```text
R_final =
    R_auto + λ * R_human
```

Start with a fixed pre-registered `λ`.

Do not optimize `λ` on the held-out evaluation benchmark.

Run an ablation:

```text
automatic reward only
vs.
automatic + human reward
```

This directly demonstrates whether HITL contributes beyond automatic RL.

---

# 26. Hard Constraints Are Not Reward

These remain deterministic:

```text
evidence ownership
candidate scope
provenance
taxonomy validity
schema validity
supported/unresolved consistency
```

Do not turn gate violations into soft reward shaping.

If deterministic validation fails:

```text
trajectory invalid for security correctness
```

and it should be excluded or separately marked rather than teaching the model that violating provenance is merely "slightly worse."

---

# 27. ART Rollout Loop

Use ART to implement the actual closed loop.

```text
for each training iteration:

    current LoRA policy
            ↓
    rollout each scenario K times
            ↓
    existing CandidatePipeline
            ↓
    automatic assessment
            ↓
    human reward if reviewed
            ↓
    ART TrajectoryGroup
            ↓
    GRPO update
            ↓
    new LoRA
            ↓
    next iteration
```

Do not implement GRPO manually.

Do not implement a new RL trainer inside VDentify.

---

# 28. Human Review Frequency During RL

Human review does not need to happen for every rollout forever.

For the thesis-sized experiment:

```text
initially review all candidate-level training outputs
```

If rollout volume becomes too large:

```text
review one representative trajectory
or
review low-confidence / disagreement cases
```

only after volume actually becomes a problem.

Do not build selective-review infrastructure before that.

---

# 29. Closed Loop

The complete loop becomes:

```text
πn
 │
 ▼
Candidate Investigation rollouts
 │
 ▼
existing MCP environment
 │
 ▼
CandidateAssessment
 │
 ├───────────────┐
 │               │
 ▼               ▼
automatic       human
reward          feedback
 │               │
 └───────┬───────┘
         ▼
      reward
         │
         ▼
       GRPO
         │
         ▼
       πn+1
         │
         └──────────────→ next iteration
```

This satisfies both:

```text
Closed-loop Reinforcement Learning
```

and:

```text
Human-in-the-Loop
```

without turning human review into an interactive agent workflow.

---

# Milestone D — Controlled Evaluation

## 30. Compare Three Conditions

To demonstrate both contributions, evaluate:

```text
A. baseline investigation policy

B. RL with automatic reward only

C. RL with automatic + human feedback
```

This is the minimum useful ablation.

Interpretation:

```text
B > A
    → closed-loop RL contributes

C > B
    → human-in-the-loop contributes
```

If differences are within baseline noise:

```text
result = inconclusive
```

Report that directly.

---

# 31. Evaluation Protocol

Use a fixed held-out project-level evaluation set.

Primary:

```text
detection over all evaluation cases
```

Non-completion:

```text
failure
```

Secondary:

```text
CWE exact
CWE family
agent error
pipeline limitation
tool calls
tokens
elapsed time
```

Do not evaluate on the training projects.

---

# 32. No Automatic Deployment

The closed loop applies to:

```text
training iterations
```

not automatic production deployment.

Do not implement:

```text
if reward improves:
    deploy production model
```

Final policy selection remains manual.

---

# 33. Minimal New Artifacts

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

ART owns its own training/checkpoint artifacts.

Do not add:

```text
custom RL database
reward service
review service
policy service
event bus
```

---

# 34. Implementation Milestones

## Milestone A — Measurement + Reproducibility

* measure existing run-to-run variance;
* fix evaluation protocol;
* add `investigation_policy_digest`;
* make investigation cache policy-aware;
* add classifier-aware `assessment_policy_digest`;
* make checkpoint/resume policy-aware;
* snapshot resolved policy configs.

## Milestone B — Trajectory + HITL

* add minimal `trajectories.jsonl`;
* reconstruct detailed trajectories from existing audit;
* archive procedure text;
* strip reasoning traces;
* add `failure_stage`;
* generate review queue;
* manually review completed candidates;
* save minimal human decisions.

## Milestone C — Closed-loop RL

* integrate ART;
* use a trainable actor only for Candidate Investigation;
* keep classifier frozen;
* prepare positive + verified negative training scenarios;
* map Candidate Investigation to ART trajectories;
* implement automatic reward;
* add human reward;
* run GRPO;
* produce new LoRA policy;
* repeat rollout → reward → update.

## Milestone D — Evaluation

Compare:

```text
baseline
vs.
automatic-reward RL
vs.
automatic + human-feedback RL
```

Use held-out projects and the pre-registered paired evaluation protocol.

---

# 35. Deferred Work

Do not implement initially:

```text
human choosing tools during analysis
human-triggered MCP rerun
multi-round human-agent dialogue
learned candidate localization
RL classifier
RL report writer
automatic deployment
complex reward model
LLM-as-judge security reward
distributed RL infrastructure beyond ART needs
```

---

# Final Scope

Implement:

```text
existing VDentify
+
policy-aware reproducibility
+
replayable candidate trajectories
+
human review
+
automatic reward
+
human reward
+
ART GRPO loop
+
trainable Candidate Investigation actor
+
controlled ablation
```

The key experimental comparison is:

```text
Baseline
        ↓

Automatic Closed-loop RL
        ↓

Automatic Closed-loop RL
+ Human-in-the-Loop feedback
```

This makes both required contributions explicit while keeping the rest of VDentify unchanged.
