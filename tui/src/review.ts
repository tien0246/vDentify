/** The review queue the backend writes, and the decisions a reviewer sends back.
 *
 * Analysis reaches a conclusion per candidate on its own. The reviewer then says
 * which of those conclusions may become confirmed findings. The exchange is two
 * files in the run directory — `review-queue.json` out, `review-decisions.json`
 * back — so a review made here is identical to one typed into the files by hand.
 */

export const REVIEW_DECISIONS = ["ACCEPT", "REJECT", "NEEDS_EVIDENCE"] as const

export type ReviewDecisionValue = (typeof REVIEW_DECISIONS)[number]

/** What a row in the prompt can do: record a decision, or ask for a direction.
 *
 * "WRITE_NOTE" is not a fourth decision. It records NEEDS_EVIDENCE like the third
 * row does, and additionally carries the note that sends the candidate back to be
 * investigated again — which is the only thing a reviewer can say that the analyst
 * is able to act on. */
export type ReviewOptionValue = ReviewDecisionValue | "WRITE_NOTE"

export interface ReviewOption {
  value: ReviewOptionValue
  label: string
  hint: string
}

export const REVIEW_OPTIONS: readonly ReviewOption[] = [
  { value: "ACCEPT", label: "Accept", hint: "Publish the classified findings" },
  { value: "REJECT", label: "Reject", hint: "Withhold: not supported by evidence" },
  { value: "NEEDS_EVIDENCE", label: "Needs evidence", hint: "Withhold: evidence cannot decide" },
  { value: "WRITE_NOTE", label: "Write note", hint: "Withhold, and investigate it again" },
]

export interface ReviewQueueFinding {
  functionName: string
  functionAddress: string
  cweId: string
  vulnerabilityType: string
}

export interface ReviewQueueItem {
  candidateId: string
  assessmentDigest: string
  conclusion: string
  conclusionReason: string
  findings: ReviewQueueFinding[]
}

/** One decision, in the snake_case shape the backend validates.
 *
 * A note on a NEEDS_EVIDENCE decision is what sends the candidate back to be
 * investigated again, so it is the one optional field worth carrying here. */
export interface ReviewDecisionRecord {
  candidate_id: string
  assessment_digest: string
  decision: ReviewDecisionValue
  note?: string
}

/** One reviewer answer: the decision, plus the direction that goes with it. */
export interface ReviewAnswer {
  decision: ReviewDecisionValue
  note?: string
}

export type ReviewChoices = Record<string, ReviewAnswer>

function requireString(source: Record<string, unknown>, key: string, where: string): string {
  const value = source[key]
  if (typeof value !== "string") throw new Error(`${where}: "${key}" must be a string`)
  return value
}

function optionalString(source: Record<string, unknown>, key: string): string {
  const value = source[key]
  return typeof value === "string" ? value : ""
}

function parseFinding(value: unknown, where: string): ReviewQueueFinding {
  if (typeof value !== "object" || value === null) {
    throw new Error(`${where}: each finding must be an object`)
  }
  const source = value as Record<string, unknown>
  return {
    functionName: optionalString(source, "function_name"),
    functionAddress: optionalString(source, "function_address"),
    cweId: optionalString(source, "cwe_id"),
    vulnerabilityType: optionalString(source, "vulnerability_type"),
  }
}

/** Read a queue file. The file is written by another process, so its shape is
 * checked here rather than assumed, and a malformed entry is named instead of
 * being silently dropped — a review that quietly skips a candidate is worse
 * than one that refuses to start. */
export function parseReviewQueue(text: string): ReviewQueueItem[] {
  let payload: unknown
  try {
    payload = JSON.parse(text)
  } catch (error) {
    throw new Error(`review-queue.json is not valid JSON: ${error instanceof Error ? error.message : String(error)}`)
  }
  if (!Array.isArray(payload)) throw new Error("review-queue.json must hold a JSON array")
  return payload.map((entry, index) => {
    const where = `review-queue.json entry ${index}`
    if (typeof entry !== "object" || entry === null) throw new Error(`${where} must be an object`)
    const source = entry as Record<string, unknown>
    const findings = source.findings
    return {
      candidateId: requireString(source, "candidate_id", where),
      assessmentDigest: requireString(source, "assessment_digest", where),
      conclusion: optionalString(source, "conclusion"),
      conclusionReason: optionalString(source, "conclusion_reason"),
      findings: Array.isArray(findings)
        ? findings.map((finding) => parseFinding(finding, where))
        : [],
    }
  })
}

/** The next queue entry still waiting for an answer, or -1 when every one has one. */
export function nextUndecidedIndex(
  items: readonly ReviewQueueItem[],
  choices: ReviewChoices,
  from = 0,
): number {
  for (let index = from; index < items.length; index += 1) {
    const item = items[index]
    if (item && choices[item.candidateId] === undefined) return index
  }
  return -1
}

/** Emit only the candidates the reviewer actually ruled on.
 *
 * A candidate left unanswered is unreviewed, and the backend already reports it
 * as such. Writing it out with an invented decision would turn "nobody looked"
 * into a judgement nobody made. */
export function buildReviewDecisions(
  items: readonly ReviewQueueItem[],
  choices: ReviewChoices,
): ReviewDecisionRecord[] {
  const records: ReviewDecisionRecord[] = []
  for (const item of items) {
    const answer = choices[item.candidateId]
    if (answer === undefined) continue
    const note = answer.note?.trim() ?? ""
    records.push({
      candidate_id: item.candidateId,
      assessment_digest: item.assessmentDigest,
      decision: answer.decision,
      ...(note === "" ? {} : { note }),
    })
  }
  return records
}

export function serializeReviewDecisions(records: readonly ReviewDecisionRecord[]): string {
  return `${JSON.stringify(records, null, 2)}\n`
}

/** "2 accepted · 1 needs evidence" — only the outcomes that occurred. */
export function reviewSummary(records: readonly ReviewDecisionRecord[]): string {
  const labels: Record<ReviewDecisionValue, string> = {
    ACCEPT: "accepted",
    REJECT: "rejected",
    NEEDS_EVIDENCE: "needs evidence",
  }
  const parts: string[] = []
  for (const decision of REVIEW_DECISIONS) {
    const count = records.filter((record) => record.decision === decision).length
    if (count > 0) parts.push(`${count} ${labels[decision]}`)
  }
  return parts.length > 0 ? parts.join(" · ") : "no decisions"
}

/** The command that republishes the report under these decisions. */
export function finalizeCommand(run: {
  beforeBinary: string | null
  afterBinary: string | null
  outputDir: string | null
}): string {
  const parts = ["vdentify"]
  if (run.beforeBinary !== null) parts.push("--vuln", run.beforeBinary)
  if (run.afterBinary !== null) parts.push("--patched", run.afterBinary)
  if (run.outputDir !== null) parts.push("--output", run.outputDir)
  parts.push("--skip-preprocessing", "--finalize-review")
  return parts.join(" ")
}
