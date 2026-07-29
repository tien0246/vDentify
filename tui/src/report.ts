/** Recognize a report-shaped artifact — the full `VulnerabilityReport`
 * (`final_report`), or the current candidate's own assessment findings
 * inside the shared `candidate_assessment` checkpoint wrapper — and
 * normalize it into a display-ready shape. Anything else returns null so
 * the caller can fall back to a generic JSON view instead of guessing at
 * an unfamiliar structure. */

export type Severity = "critical" | "high" | "medium" | "low" | "info"

const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"]

export interface PatchDescriptionView {
  whatChanged?: string
  howItFixes?: string
}

export interface FindingView {
  severity: Severity
  verified: boolean
  functionName: string
  functionAddress?: string
  vulnerabilityType?: string
  cweId?: string
  cvssEstimate?: number
  confidence?: number
  featureContext?: string
  rootCause?: string
  sourceFunction?: string
  sinkFunction?: string
  callChain: string[]
  exploitability?: string
  attackVectors: string[]
  patchDescription?: PatchDescriptionView
}

export interface ReportView {
  /** True only for the full final `VulnerabilityReport` (`final_report`
   * artifact) — false for the per-candidate assessment fallback, which
   * reuses the same finding-card rendering but isn't the run's final report
   * and shouldn't be treated as one (e.g. for run-level summary display). */
  isFullReport: boolean
  executiveSummary?: string
  binaryInfo?: string
  overallRiskAssessment?: string
  recommendations: string[]
  findings: FindingView[]
  qualityScore?: number
}

function record(value: unknown): Record<string, unknown> | undefined {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>
  }
  return undefined
}

function str(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined
  const trimmed = value.trim()
  return trimmed.length > 0 ? trimmed : undefined
}

function num(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined
}

function strArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : []
}

function severityOf(value: unknown): Severity {
  // `severity` is usually a plain string, but some payloads carry it as an
  // enum-like `{ value: "high" }` wrapper.
  const raw = str(value) ?? str(record(value)?.value) ?? "info"
  const normalized = raw.toLowerCase()
  return (SEVERITIES as readonly string[]).includes(normalized) ? (normalized as Severity) : "info"
}

function normalizeFinding(value: unknown): FindingView | undefined {
  const finding = record(value)
  if (!finding) return undefined
  const patch = record(finding.patch_description)
  return {
    severity: severityOf(finding.severity),
    verified: finding.verified === true,
    functionName: str(finding.function_name) ?? "?",
    functionAddress: str(finding.function_address),
    vulnerabilityType: str(finding.vulnerability_type),
    cweId: str(finding.cwe_id),
    cvssEstimate: num(finding.cvss_estimate),
    confidence: num(finding.confidence),
    featureContext: str(finding.feature_context),
    rootCause: str(finding.root_cause),
    sourceFunction: str(finding.source_function),
    sinkFunction: str(finding.sink_function),
    callChain: strArray(finding.call_chain),
    exploitability: str(finding.exploitability),
    attackVectors: strArray(finding.attack_vectors),
    patchDescription: patch
      ? { whatChanged: str(patch.what_changed), howItFixes: str(patch.how_it_fixes) }
      : undefined,
  }
}

function normalizeFindings(value: unknown): FindingView[] {
  return Array.isArray(value)
    ? value.map(normalizeFinding).filter((finding): finding is FindingView => finding !== undefined)
    : []
}

function normalizeReport(data: Record<string, unknown>): ReportView {
  const quality = record(data.analysis_quality)
  return {
    isFullReport: true,
    executiveSummary: str(data.executive_summary),
    binaryInfo: str(data.binary_info),
    overallRiskAssessment: str(data.overall_risk_assessment),
    recommendations: strArray(data.recommendations),
    findings: normalizeFindings(data.findings),
    qualityScore: quality ? num(quality.score) : undefined,
  }
}

export function detectReport(value: unknown, candidateId?: string | null): ReportView | null {
  const data = record(value)
  if (!data) return null
  // The full final report: one VulnerabilityReport with an executive summary
  // and a flat list of findings across every candidate.
  if (Array.isArray(data.findings) && typeof data.executive_summary === "string") {
    return normalizeReport(data)
  }
  // The shared per-candidate checkpoint wrapper: `{ assessments: { <id>:
  // CandidateAssessment } }`. Only the currently selected candidate's own
  // findings are relevant here — showing every candidate's assessment would
  // reintroduce the "every candidate looks identical" bug this view exists
  // to avoid.
  const assessments = record(data.assessments)
  if (assessments && candidateId) {
    const assessment = record(assessments[candidateId])
    if (assessment && Array.isArray(assessment.findings)) {
      return {
        isFullReport: false,
        recommendations: [],
        findings: normalizeFindings(assessment.findings),
      }
    }
  }
  return null
}

export interface AnalysisEntryView {
  functionName: string
  functionAddress?: string
  changeDescription?: string
  reasoning?: string
  interestingPatterns: string[]
  summary?: string
}

export type CandidateDisposition = "security_relevant" | "non_security" | "unresolved"

export interface InvestigationView {
  analyses: AnalysisEntryView[]
  disposition: CandidateDisposition
}

function normalizeAnalysisEntry(value: unknown): AnalysisEntryView | undefined {
  const entry = record(value)
  if (!entry) return undefined
  return {
    functionName: str(entry.function_name) ?? "?",
    functionAddress: str(entry.function_address),
    changeDescription: str(entry.change_description),
    reasoning: str(entry.reasoning),
    interestingPatterns: strArray(entry.interesting_patterns),
    summary: str(entry.summary),
  }
}

function candidateDisposition(value: unknown): CandidateDisposition {
  if (!Array.isArray(value) || value.length === 0) return "unresolved"
  const statuses = value
    .map((coverage) => str(record(coverage)?.status))
    .filter((status): status is string => status !== undefined)
  if (statuses.includes("supports")) return "security_relevant"
  if (statuses.length === value.length && statuses.every((status) => status === "non_security")) {
    return "non_security"
  }
  return "unresolved"
}

/** Recognize the candidate's own investigation conclusions — the LLM's
 * per-function analysis (`change_description`, `reasoning`, `summary`) and
 * per-change coverage inside the shared `candidate_investigation`
 * checkpoint wrapper (`{ entries: { <digest>: CandidateInvestigation } }`,
 * keyed by contract digest, not candidate id) — before classification has
 * assigned a CWE/severity. Returns null for anything else, or when the
 * current candidate has no investigation entry yet. */
export function detectInvestigation(
  value: unknown,
  candidateId?: string | null,
): InvestigationView | null {
  const data = record(value)
  if (!data || !candidateId) return null
  const entries = record(data.entries)
  if (!entries) return null
  const match = Object.values(entries).find(
    (entry) => record(entry)?.candidate_id === candidateId,
  )
  const matchRecord = record(match)
  if (!matchRecord || !Array.isArray(matchRecord.analyses)) return null
  const analyses = matchRecord.analyses
    .map(normalizeAnalysisEntry)
    .filter((entry): entry is AnalysisEntryView => entry !== undefined)
  if (analyses.length === 0) return null
  return {
    analyses,
    disposition: candidateDisposition(matchRecord.change_coverage),
  }
}
