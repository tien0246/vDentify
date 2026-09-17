# TODO — Human-in-the-Loop for VDentify

Scope is [PLAN.md](PLAN.md): a reviewer decides which completed candidate
assessments become confirmed findings. No RL, no ART, no reward, no trajectory
training, no LoRA, no fine-tuning, no policy optimization.

---

## Done

- [x] **Review models** — `ReviewQueueItem`, `ReviewQueueFinding`, `ReviewDecision`
      in `src/vdentify/review.py`. No generic review framework.
- [x] **Assessment digest** — `assessment_digest()` identifies the exact
      assessment content a decision was made against.
- [x] **Queue generation** — every run writes `<output>/review-queue.json` from the
      assessments the pipeline completed.
- [x] **Human input** — the reviewer copies the queue, adds a `decision`, and saves
      `<output>/review-decisions.json`. No web UI, no daemon.
- [x] **Decision validation** — the candidate exists, the digest still matches
      (otherwise `STALE REVIEW`), the decision word is one of the three, and no
      candidate is decided twice. Every problem is reported in one pass.
- [x] **Decision application** — `apply_review_decisions()` groups assessments into
      accepted / rejected / needs_evidence / undecided.
- [x] **Final-report filtering** — `--finalize-review` publishes only accepted
      assessments; withheld findings are named in the report diagnostics.
- [x] **Human-triggered re-investigation (PLAN.md §7 future work)** — a `note` on a
      `NEEDS_EVIDENCE` decision reopens the candidate and is put to the analyst as the
      question to settle. The direction is framed as a question, never a fact, so a
      rerun can still end unresolved; it is part of the investigation cache key and of
      the analysis contract digest. A re-investigated candidate is unreviewed again and
      publishes nothing until the next review.
- [x] **Tests** — `tests/test_review.py`.
- [x] **TUI review prompt** — `tui/src/review.ts` plus the `ReviewDialog` and
      `ReviewDoneDialog` option pickers; the prompt opens when a run finishes and writes
      the same `review-decisions.json` a hand review would.
- [x] **Docs** — the Human Review and OpenTUI Controls sections of `docs/usage.md`.

---

## Open

- [ ] Nothing is outstanding for the scope in PLAN.md.

---

## Deferred (explicitly out of scope)

- Review sampling, review prioritization, a review web service, interactive MCP
  approval (PLAN.md §13).
- Any *automatic* rerun. A candidate is only re-investigated because a reviewer wrote a
  direction for it; nothing reopens a candidate on its own.
