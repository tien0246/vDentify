import { describe, expect, test } from "bun:test"

import {
  REVIEW_OPTIONS,
  buildReviewDecisions,
  finalizeCommand,
  nextUndecidedIndex,
  parseReviewQueue,
  reviewSummary,
  serializeReviewDecisions,
  type ReviewQueueItem,
} from "../src/review"

const queueText = JSON.stringify([
  {
    candidate_id: "cand-0001",
    assessment_digest: "8fa6ce5cf51571ee",
    conclusion: "supported",
    conclusion_reason: "The copy leaves the destination extent.",
    findings: [
      {
        function_name: "copy_field",
        function_address: "0x401a20",
        cwe_id: "CWE-787",
        vulnerability_type: "Buffer Overflow",
      },
    ],
  },
  {
    candidate_id: "cand-0002",
    assessment_digest: "5450d7d67946d067",
    conclusion: "unresolved",
    conclusion_reason: "Callee semantics are not established.",
    findings: [],
  },
])

function items(): ReviewQueueItem[] {
  return parseReviewQueue(queueText)
}

describe("review queue parsing", () => {
  test("reads the queue the backend writes", () => {
    const parsed = items()
    expect(parsed.map((item) => item.candidateId)).toEqual(["cand-0001", "cand-0002"])
    expect(parsed[0]?.findings[0]?.cweId).toBe("CWE-787")
    expect(parsed[1]?.findings).toEqual([])
  })

  test("a malformed file is named instead of being read as empty", () => {
    expect(() => parseReviewQueue("{")).toThrow(/not valid JSON/)
    expect(() => parseReviewQueue('{"cand-0001": "ACCEPT"}')).toThrow(/JSON array/)
    expect(() => parseReviewQueue('[{"conclusion": "supported"}]')).toThrow(/entry 0/)
  })
})

describe("review decisions", () => {
  test("only the candidates actually ruled on are written out", () => {
    const records = buildReviewDecisions(items(), { "cand-0001": { decision: "ACCEPT" } })
    expect(records).toEqual([
      {
        candidate_id: "cand-0001",
        assessment_digest: "8fa6ce5cf51571ee",
        decision: "ACCEPT",
      },
    ])
  })

  test("each decision carries the digest it was made against", () => {
    const records = buildReviewDecisions(items(), {
      "cand-0001": { decision: "REJECT" },
      "cand-0002": { decision: "NEEDS_EVIDENCE" },
    })
    expect(records.map((record) => record.assessment_digest)).toEqual([
      "8fa6ce5cf51571ee",
      "5450d7d67946d067",
    ])
  })

  test("the serialized file round-trips as JSON", () => {
    const records = buildReviewDecisions(items(), { "cand-0002": { decision: "REJECT" } })
    expect(JSON.parse(serializeReviewDecisions(records))).toEqual(records)
  })

  test("the cursor lands on the next candidate still waiting", () => {
    expect(nextUndecidedIndex(items(), {})).toBe(0)
    expect(nextUndecidedIndex(items(), { "cand-0001": { decision: "ACCEPT" } })).toBe(1)
    expect(
      nextUndecidedIndex(items(), {
        "cand-0001": { decision: "ACCEPT" },
        "cand-0002": { decision: "REJECT" },
      }),
    ).toBe(-1)
  })

  test("the summary names only the outcomes that occurred", () => {
    const records = buildReviewDecisions(items(), {
      "cand-0001": { decision: "ACCEPT" },
      "cand-0002": { decision: "ACCEPT" },
    })
    expect(reviewSummary(records)).toBe("2 accepted")
    expect(reviewSummary([])).toBe("no decisions")
  })
})

describe("finalize command", () => {
  test("reproduces the run under the recorded decisions", () => {
    expect(
      finalizeCommand({
        beforeBinary: "./bins/vuln",
        afterBinary: "./bins/patched",
        outputDir: "./output",
      }),
    ).toBe(
      "vdentify --vuln ./bins/vuln --patched ./bins/patched --output ./output " +
        "--skip-preprocessing --finalize-review",
    )
  })

  test("omits what the run never reported", () => {
    expect(
      finalizeCommand({ beforeBinary: null, afterBinary: null, outputDir: null }),
    ).toBe("vdentify --skip-preprocessing --finalize-review")
  })
})

describe("reviewer direction", () => {
  test("a note rides along with the decision it was written for", () => {
    const records = buildReviewDecisions(items(), {
      "cand-0001": { decision: "NEEDS_EVIDENCE", note: "  Establish the free site.  " },
    })
    expect(records[0]).toEqual({
      candidate_id: "cand-0001",
      assessment_digest: "8fa6ce5cf51571ee",
      decision: "NEEDS_EVIDENCE",
      note: "Establish the free site.",
    })
  })

  test("an empty note is left out rather than written as one", () => {
    const records = buildReviewDecisions(items(), {
      "cand-0001": { decision: "NEEDS_EVIDENCE", note: "   " },
    })
    expect(records[0]).not.toHaveProperty("note")
  })

  test("the prompt offers the three decisions and a way to direct the rerun", () => {
    expect(REVIEW_OPTIONS.map((option) => option.value)).toEqual([
      "ACCEPT",
      "REJECT",
      "NEEDS_EVIDENCE",
      "WRITE_NOTE",
    ])
  })
})
