# VDentify — Human-in-the-Loop Only

## 1. Goal

Thêm Human-in-the-Loop để reviewer kiểm tra kết quả phân tích trước khi report được coi là hoàn tất.

Không có:

* RL
* ART
* reward
* trajectory training
* LoRA
* model fine-tuning
* policy optimization

---

## 2. Architecture

```text
Binary pair
    ↓
Preprocessing
    ↓
Candidate localization
    ↓
Evidence collection
    ↓
Candidate Investigation
    ↓
Evidence binding
    ↓
CWE Classification
    ↓
Deterministic gates
    ↓
CandidateAssessment
    ↓
Human Review
    ↓
Final Report
```

Human chỉ review **candidate result đã hoàn tất**.

Không chen human vào từng tool call.

---

## 3. Human Decisions

Chỉ cần 3 lựa chọn:

```text
ACCEPT
REJECT
NEEDS_EVIDENCE
```

Ý nghĩa:

```text
ACCEPT
    kết quả đủ bằng chứng

REJECT
    kết luận sai / không được evidence support

NEEDS_EVIDENCE
    chưa đủ bằng chứng để quyết định
```

---

## 4. Minimal Review Schema

```json
{
  "candidate_id": "...",
  "assessment_digest": "...",
  "decision": "NEEDS_EVIDENCE",
  "reason_code": "callee_semantics_unproven",
  "note": "Callee semantics are not established."
}
```

Required:

```text
candidate_id
assessment_digest
decision
```

Optional:

```text
reason_code
note
```

Không cần:

```text
reward
investigation_quality
oracle_blind
label_source
rollout_id
policy_digest cho training
```

---

## 5. Review Queue

Sau khi analysis hoàn tất:

```text
CandidateAssessment[]
        ↓
generate review-queue.json
        ↓
human review
        ↓
review-decisions.json
```

Review:

```text
SUPPORTED
REJECTED
INSUFFICIENT
```

Chỉ include `AGENT_ERROR` nếu thực sự có assessment review được.

---

## 6. Stale Review Protection

`assessment_digest` dùng để bảo đảm human đang review đúng assessment.

```text
decision.assessment_digest
        ==
current assessment digest
```

Nếu khác:

```text
STALE REVIEW
```

không áp decision cũ.

Đây là đủ; không cần workflow/versioning framework khác.

---

## 7. Applying Human Decisions

### ACCEPT

```text
CandidateAssessment
    ↓
approved
    ↓
included in final reporting
```

### REJECT

```text
CandidateAssessment
    ↓
rejected by reviewer
    ↓
excluded from final finding
```

Giữ assessment gốc trong artifact để audit.

### NEEDS_EVIDENCE

Phase đầu:

```text
CandidateAssessment
    ↓
mark as needs_evidence
    ↓
do not publish as confirmed finding
```

**Không tự động rerun MCP ngay.**

Human-triggered evidence rerun để future work.

---

## 8. Final Report

Final report chỉ lấy các finding:

```text
deterministic gates passed
AND
human decision == ACCEPT
```

REJECT:

```text
không đưa vào confirmed findings
```

NEEDS_EVIDENCE:

```text
đưa vào unresolved / needs-review section
hoặc exclude khỏi confirmed findings
```

---

## 9. Audit

Giữ:

```text
original CandidateAssessment
human decision
reason_code
note
timestamp nếu đã có infrastructure sẵn
```

Không cần:

```text
event bus
review database
review service
approval service
workflow engine
```

JSON artifact là đủ.

---

## 10. Files

Chỉ cần:

```text
run/
    existing analysis artifacts
    existing audit/

    review-queue.json
    review-decisions.json
```

Nếu hiện tại đã có:

```text
trajectories.jsonl
policy-snapshot/
```

và chúng chỉ phục vụ RL, có thể bỏ.

Nếu chúng đang phục vụ reproducibility độc lập với RL thì giữ riêng, nhưng không cần cho HITL.

---

## 11. Implementation

### Step 1 — Review models

Implement:

```text
ReviewQueueItem
ReviewDecision
```

Không tạo generic review framework.

---

### Step 2 — Queue generation

Sau khi tất cả `CandidateAssessment` hoàn tất:

```text
generate_review_queue(assessments)
```

ghi:

```text
review-queue.json
```

---

### Step 3 — Human input

Human sửa/tạo:

```text
review-decisions.json
```

Không cần web UI ở phase đầu.

JSON/manual CLI là đủ.

---

### Step 4 — Decision validation

Validate:

```text
candidate exists
assessment_digest matches
decision is valid
no duplicate decision
```

---

### Step 5 — Apply decisions

Implement một function nhỏ:

```text
apply_review_decisions(
    assessments,
    decisions
)
```

Output:

```text
accepted
rejected
needs_evidence
```

---

### Step 6 — Report integration

Report chỉ publish confirmed finding khi:

```text
assessment passed deterministic gates
AND
human accepted
```

---

## 12. CLI

Chỉ cần tối đa 2 command/workflow:

```text
vdentify analyze
```

tạo analysis + review queue.

Sau human review:

```text
vdentify finalize
```

đọc decisions và generate final report.

Nếu CLI hiện tại dễ hỗ trợ hơn thì có thể dùng:

```text
vdentify analyze --finalize-review
```

Không tạo daemon hay long-running review process.

---

## 13. Do Not Implement

Không làm:

```text
ART
GRPO
RL
reward functions
training scenarios
LoRA
rollout groups
training checkpoint
automatic policy update
human reward
automatic reward
trajectory persistence cho RL
review sampling
review prioritization
review web service
interactive MCP approval
automatic NEEDS_EVIDENCE rerun
```

---

## 14. Minimal Flow

```text
Analyze
   ↓
CandidateAssessment
   ↓
review-queue.json
   ↓
Human
   ↓
review-decisions.json
   ↓
Validate
   ↓
ACCEPT / REJECT / NEEDS_EVIDENCE
   ↓
Final Report
```

---

# Final Scope

Implement only:

```text
ReviewQueueItem
ReviewDecision
assessment_digest validation
review queue generation
decision application
final-report filtering
```

Everything else stays as existing VDentify behavior.
