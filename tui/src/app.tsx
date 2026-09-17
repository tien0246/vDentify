import {
  useKeyboard,
  useRenderer,
  useSelectionHandler,
  useTerminalDimensions,
} from "@opentui/solid"
import { createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js"
import { type SetStoreFunction } from "solid-js/store"
import { isAbsolute, resolve } from "node:path"

import {
  type AuditPair,
  pairAuditRecords,
  pairEventBackedToolOperation,
  parseAuditNdjson,
} from "./audit"
import { startBackend, type BackendHandle } from "./backend"
import { applyBackendUpdates, type BackendUpdate } from "./reducer"
import {
  buildReviewDecisions,
  finalizeCommand,
  nextUndecidedIndex,
  parseReviewQueue,
  reviewSummary,
  serializeReviewDecisions,
  type ReviewChoices,
  type ReviewOptionValue,
  type ReviewQueueItem,
} from "./review"
import { copyText } from "./services/clipboard"
import {
  buildGanttRows,
  candidateDisplayStatus,
  candidateScopes,
  currentCandidateScope,
  groupScopesByCandidate,
  selectScope,
} from "./selectors"
import {
  createFrontendStore,
  type FrontendState,
  type OperationState,
  type RunState,
  type ScopeState,
  type SelectedTab,
} from "./state"
import { statusColor, statusMark, theme, toggleTheme } from "./theme"
import { ActionBar } from "./components/action-bar"
import { ConfirmDialog } from "./components/confirm-dialog"
import { ReviewDialog } from "./components/review-dialog"
import { ReviewDoneDialog } from "./components/review-done-dialog"
import { DetailHeader } from "./components/detail-header"
import { DetailTabs } from "./components/detail-tabs"
import { ErrorView } from "./components/error-view"
import { LogView } from "./components/log-view"
import { OutputView } from "./components/output-view"
import { RunHeader } from "./components/run-header"
import { RunSummaryView } from "./components/run-summary-view"
import { StreamView, type StreamEntry } from "./components/stream-view"
import type {
  ArtifactValue,
  DetailTab,
  ErrorEntry,
  FilterValue,
  LogEntry,
  WorkUnitItem,
} from "./components/types"
import { WorkUnitList } from "./components/work-unit-list"

const filters: FilterValue[] = ["All", "Running", "Failed", "Candidates", "System", "Report"]
// A long agentic investigation can rack up thousands of tool/LLM calls for
// one candidate. Each rendered entry allocates several native text buffers
// (@opentui/core), and unbounded growth here is what crashes the whole TUI
// with "Failed to create TextBuffer" during a long real run — so every
// list below is capped to its most recent entries, oldest first.
const MAX_RENDERED_ENTRIES = 400
// One frame at the renderer's 30 fps target (see index.tsx). Backend updates
// that arrive within the same frame are folded into a single store write, so
// the reactive graph runs at the frame rate rather than the event rate.
const UPDATE_FLUSH_INTERVAL_MS = 33
const tabNames: Record<SelectedTab, DetailTab> = {
  logs: "Activity",
  stream: "Full Log",
  output: "Result",
  errors: "Issues",
  summary: "Summary",
}
const tabValues: Record<DetailTab, SelectedTab> = {
  Activity: "logs",
  "Full Log": "stream",
  Result: "output",
  Issues: "errors",
  Summary: "summary",
}

export interface DashboardProps {
  state: FrontendState
  setState: SetStoreFunction<FrontendState>
  stopBackend: () => void | Promise<void>
  exitTui?: () => void
}

function elapsed(scope: ScopeState): string {
  return scope.elapsedSeconds > 0 ? `  ${scope.elapsedSeconds.toFixed(1)}s` : ""
}

function stageLabel(scope: ScopeState): string {
  if (scope.stage === "investigation") return "Investigation"
  if (scope.stage === "work-orders") return "Evidence requests"
  if (scope.stage === "classification") return "Classification"
  return scope.name
}

function candidateWorkflow(scopes: ScopeState[]): string {
  const marker = (stage: string): string => {
    const matching = scopes.filter((scope) => scope.stage === stage)
    if (matching.some((scope) => scope.status === "running")) return "●"
    if (matching.some((scope) => scope.status === "failed")) return "×"
    if (matching.some((scope) => scope.status === "completed")) return "✓"
    return "○"
  }
  const evidenceReady = scopes.some((scope) => scope.artifactPaths.length > 0) ? "✓" : "○"
  return `Evidence ${evidenceReady}  Investigate ${marker("investigation")}  ` +
    `Refine ${marker("work-orders")}  Classify ${marker("classification")}`
}

function operationsForScopes(state: FrontendState, scopes: ScopeState[]): OperationState[] {
  const ids = new Set(scopes.flatMap((scope) => scope.operationIds))
  return [...ids]
    .map((id) => state.operations[id])
    .filter((operation): operation is OperationState => operation !== undefined)
    .sort((left, right) => left.startedAt.localeCompare(right.startedAt))
}

/** Names of the in-flight operations, bucketed by the scope they belong to.
 *
 * The sidebar only ever shows what a candidate is doing *right now*, but it
 * used to get there by materialising every operation of every candidate
 * (`operationsForScopes` per row) and filtering for the running ones — a full
 * pass over the run's entire call history to find the two or three calls
 * actually in flight. `runningOperationIds` is already exactly that short
 * list, so one pass over it replaces the whole scan. */
function runningOperationNamesByScope(state: FrontendState): Map<string, string[]> {
  const byScope = new Map<string, string[]>()
  for (const id of state.runningOperationIds) {
    const operation = state.operations[id]
    if (operation === undefined) continue
    const names = byScope.get(operation.scopeId)
    if (names === undefined) byScope.set(operation.scopeId, [operation.name])
    else names.push(operation.name)
  }
  return byScope
}

// `run.elapsedSeconds` only ever gets a value from the backend's own
// run.completed/run.failed event — while a run is in progress it just sits
// at 0 the whole time. Pulled out as a pure function (of the run state and
// "now") so the actual time math is unit-testable directly, independent of
// the setInterval + createMemo wiring around it (which a headless render
// pass can't observe ticking — a confirmed limitation of this test harness,
// not something specific to this feature).
export function computeLiveElapsedSeconds(run: RunState, nowMs: number): number {
  if (run.status === "running" && run.startedAt) {
    const started = Date.parse(run.startedAt)
    if (!Number.isNaN(started)) return Math.max(0, (nowMs - started) / 1000)
  }
  return run.elapsedSeconds
}

// Pulled out as a pure function (of plain booleans, not signal accessors) so
// the actual decision is unit-testable directly, independent of whether a
// post-mount signal update to atBottomByTab[tab] is observable through a
// full render pass in this test harness (a confirmed limitation — see the
// atBottom-default comments above where streamAtBottom/outputAtBottom/
// errorsAtBottom are declared).
export function shouldShowJumpButton(
  tab: SelectedTab,
  showDetail: boolean,
  atBottomByTab: Record<SelectedTab, boolean>,
): boolean {
  if (!showDetail || tab === "summary") return false
  return !atBottomByTab[tab]
}

// evidence_bundle is the deterministic pre-analysis input (diff hunks,
// callers/callees) — it isn't report-shaped, so it only ever renders as a
// raw JSON dump, which is exactly the noise Result is meant to filter out.
export function filterResultArtifactPaths(
  paths: readonly string[],
  scopes: readonly ScopeState[],
): string[] {
  const typeByPath = new Map<string, string>()
  for (const scope of scopes) {
    for (const [path, type] of Object.entries(scope.artifactTypes)) typeByPath.set(path, type)
  }
  return paths.filter((path) => typeByPath.get(path) !== "evidence_bundle")
}

function systemPrefix(scope: ScopeState): string {
  const number = new Map([
    ["preprocessing", "01"],
    ["mcp-startup", "02"],
    ["mcp-preflight", "03"],
    ["candidate-selection", "04"],
    ["compact-evidence", "05"],
  ]).get(scope.id)
  if (number) return `${statusMark(scope.status)}${number}`
  if (scope.group === "report") return `${statusMark(scope.status)}R`
  if (scope.group === "finalization") return `${statusMark(scope.status)}F`
  return `${statusMark(scope.status)}·`
}

export function buildWorkflowItems(state: FrontendState): WorkUnitItem[] {
  const systemScopes = state.scopeOrder
    .map((id) => state.scopes[id])
    .filter((scope): scope is ScopeState => scope !== undefined && scope.candidateId === null)
  const beforeCandidates = systemScopes.filter(
    (scope) => !["report", "finalization"].includes(scope.group),
  )
  const afterCandidates = systemScopes.filter((scope) =>
    ["report", "finalization"].includes(scope.group),
  )
  const scopeItem = (scope: ScopeState, group: WorkUnitItem["group"]): WorkUnitItem => ({
    id: `scope-row:${scope.id}`,
    scopeId: scope.id,
    prefix: systemPrefix(scope),
    name: scope.name,
    description: `${scope.status}${elapsed(scope)}`,
    status: scope.status,
    group,
    issueCount: scope.errorCount + scope.warningCount,
  })
  // "final-report" is NOT a redundant duplicate of "report:writer" — it is
  // the only scope the backend ever attaches the final_report artifact
  // (tui-result.json) to (see structured_backend.py). Omitting its row
  // entirely (an earlier version of this fix did exactly that) made that
  // scope unselectable, which made the Result tab's final report content
  // permanently unreachable once the run finished — a real regression, not
  // just a cosmetic one. So it still needs a row; what it doesn't need is
  // a SEPARATE row from "Writing final report" once it exists, since by
  // then report-writing is done anyway. Merge them: show "Writing final
  // report" backed by the report:writer scope while writing is still in
  // progress, then re-point that same row at the final-report scope the
  // moment it exists, so selecting it surfaces the actual artifact.
  const finalReportScope = afterCandidates.find((scope) => scope.id === "final-report")
  const afterCandidateItems: WorkUnitItem[] = []
  for (const scope of afterCandidates) {
    // Finalization is five near-instant deterministic checks (reconcile,
    // validate report and tool provenance, then score report quality
    // quality) — pure Python calls with no operations or artifacts of their
    // own ever attached to their scopes, so there's nothing to drill into.
    if (scope.group === "finalization") continue
    if (scope.id === "final-report") continue // merged into the row below
    if (scope.id === "report:writer" && finalReportScope) {
      afterCandidateItems.push({ ...scopeItem(finalReportScope, "report"), name: scope.name })
      continue
    }
    afterCandidateItems.push(scopeItem(scope, "report"))
  }
  // Defensive fallback: "final-report" always follows "report:writer" in
  // practice, but if that ever isn't true, still surface its own row rather
  // than silently dropping the only way to reach the final report artifact.
  if (finalReportScope && !afterCandidateItems.some((item) => item.scopeId === finalReportScope.id)) {
    afterCandidateItems.push(scopeItem(finalReportScope, "report"))
  }
  const scopesByCandidate = groupScopesByCandidate(state)
  const runningByScope = runningOperationNamesByScope(state)
  const candidateItems = state.candidateOrder.flatMap((candidateId, index) => {
    const candidate = state.candidates[candidateId]
    if (!candidate) return []
    const scopes = scopesByCandidate.get(candidateId) ?? []
    const current = currentCandidateScope(scopes)
    if (!current) return []
    const round = current.round ? ` R${current.round}` : ""
    const active = scopes.flatMap((scope) => runningByScope.get(scope.id) ?? [])
    const ordinal = String(index + 1).padStart(2, "0")
    const displayStatus = candidateDisplayStatus(candidate, current)
    const description = displayStatus === "queued"
      ? "Queued  ·  evidence ready"
      : `${stageLabel(current)}${round}  ·  ${displayStatus}`
    return [{
      id: `candidate-row:${candidateId}`,
      scopeId: current.id,
      prefix: `${statusMark(displayStatus)}C${ordinal}`,
      name: candidate.functionName,
      description,
      status: displayStatus,
      group: "candidates",
      candidateId,
      address: candidate.beforeAddress || candidate.afterAddress,
      workflow: candidateWorkflow(scopes),
      activeOperations: active.join("  ·  "),
      issueCount: scopes.reduce(
        (total, scope) => total + scope.errorCount + scope.warningCount,
        0,
      ),
    } satisfies WorkUnitItem]
  })
  return [
    ...beforeCandidates.map((scope) => scopeItem(scope, "system")),
    ...candidateItems,
    ...afterCandidateItems,
  ]
}

function itemForSelection(state: FrontendState, items: WorkUnitItem[]): WorkUnitItem | undefined {
  const scope = selectScope(state)
  if (!scope) return undefined
  return items.find((item) =>
    scope.candidateId ? item.candidateId === scope.candidateId : item.scopeId === scope.id,
  )
}

function visibleForFilter(item: WorkUnitItem, filter: FilterValue): boolean {
  if (filter === "All") return true
  if (filter === "Running") return item.status === "running"
  if (filter === "Failed") return ["failed", "cancelled", "warning"].includes(item.status)
  if (filter === "Candidates") return item.candidateId !== undefined
  if (filter === "Report") {
    const group = item.scopeId.split(":", 1)[0]
    return group === "report" || group === "finalization" || item.prefix.endsWith("R") || item.prefix.endsWith("F")
  }
  return item.candidateId === undefined
}

export function timestamp(value: string): string {
  // Event timestamps are UTC ISO-8601; render them in the machine's local
  // timezone instead of showing the raw UTC clock value unlabeled.
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) {
    const time = value.includes("T") ? value.split("T")[1] : value
    return (time ?? value).replace("Z", "").slice(0, 8)
  }
  return date.toLocaleTimeString("en-GB", { hour12: false })
}

function backendMessage(line: string): string {
  return line
    .replace(/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+\[(?:INFO|DEBUG)\]\s+[^:]+:\s*/, "")
    .replace(/^stderr:\s*/, "")
}

async function readArtifacts(
  paths: readonly string[],
  outputDir: string | null,
): Promise<ArtifactValue[]> {
  return Promise.all(
    paths.map(async (path) => {
      const artifactPath = !isAbsolute(path) && outputDir ? resolve(outputDir, path) : path
      try {
        return { path, value: await Bun.file(artifactPath).json() }
      } catch (error) {
        return { path, error: error instanceof Error ? error.message : String(error) }
      }
    }),
  )
}

/** Read the review queue a finished run wrote, if it wrote one. */
async function readReviewQueue(outputDir: string): Promise<ReviewQueueItem[]> {
  const file = Bun.file(resolve(outputDir, "review-queue.json"))
  if (!(await file.exists())) return []
  return parseReviewQueue(await file.text())
}

async function readAuditPairs(
  outputDir: string,
): Promise<{ llm: Map<string, AuditPair>; tool: Map<string, AuditPair> }> {
  const readNdjson = async (filename: string) => {
    try {
      return await Bun.file(resolve(outputDir, "audit", filename)).text()
    } catch {
      return ""
    }
  }
  const [llmText, toolText] = await Promise.all([
    readNdjson("llm-calls.jsonl"),
    readNdjson("tool-calls.jsonl"),
  ])
  return {
    llm: pairAuditRecords(parseAuditNdjson(llmText), "llm"),
    tool: pairAuditRecords(parseAuditNdjson(toolText), "tool"),
  }
}

export function layoutMode(width: number): "wide" | "compact" | "narrow" {
  if (width >= 120) return "wide"
  if (width >= 80) return "compact"
  return "narrow"
}

export function Dashboard(props: DashboardProps) {
  const dimensions = useTerminalDimensions()
  const renderer = useRenderer()
  const [filter, setFilter] = createSignal<FilterValue>("All")
  const [focusIndex, setFocusIndex] = createSignal(0)
  const [dialogChoice, setDialogChoice] = createSignal<"cancel" | "confirm">("cancel")
  const [reviewQueue, setReviewQueue] = createSignal<ReviewQueueItem[]>([])
  const [reviewIndex, setReviewIndex] = createSignal(0)
  const [reviewOption, setReviewOption] = createSignal(0)
  const [reviewChoices, setReviewChoices] = createSignal<ReviewChoices>({})
  const [reviewMode, setReviewMode] = createSignal<"decide" | "note">("decide")
  const [reviewSaved, setReviewSaved] = createSignal("")
  const [newEventCount, setNewEventCount] = createSignal(0)
  const [logsAtBottom, setLogsAtBottom] = createSignal(true)
  // Same "already caught up" signal as logsAtBottom, but for the other three
  // scrollable tabs — each one's own view reports it back via onScrollState,
  // the same way LogView already did. Without this, the floating "Jump to
  // latest" button only ever hid itself on Activity; on every other tab it
  // stayed visible even immediately after jumping to the bottom.
  //
  // Defaults to false (button visible), unlike logsAtBottom's true: Activity
  // is the tab you're usually already following live, so assuming "caught
  // up" until proven otherwise is the common case. Full Log/Result/Issues
  // are tabs you navigate INTO to look something up, with no equivalent
  // assumption — defaulting them to "not confirmed at the bottom" means the
  // jump affordance is available until the view's own scroll report (fired
  // on mount, on scroll, and on content changes) says there's truly nothing
  // below to jump to.
  const [streamAtBottom, setStreamAtBottom] = createSignal(false)
  const [outputAtBottom, setOutputAtBottom] = createSignal(false)
  const [errorsAtBottom, setErrorsAtBottom] = createSignal(false)
  const [focusedStreamEntryId, setFocusedStreamEntryId] = createSignal<string | undefined>(
    undefined,
  )
  // `run.elapsedSeconds` only ever gets a value from the backend's own
  // run.completed/run.failed event — while a run is in progress it just sits
  // at 0 the whole time. This ticks a live clock client-side from
  // `run.startedAt`, so "elapsed" actually counts up during the run instead
  // of only appearing once it's already over.
  const [nowTick, setNowTick] = createSignal(Date.now())
  const tickTimer = setInterval(() => setNowTick(Date.now()), 1000)
  onCleanup(() => clearInterval(tickTimer))
  const liveElapsedSeconds = createMemo(() => {
    return computeLiveElapsedSeconds(props.state.run, nowTick())
  })
  const jumpByTab: Record<SelectedTab, () => void> = {
    logs: () => undefined,
    stream: () => undefined,
    output: () => undefined,
    errors: () => undefined,
    summary: () => undefined,
  }
  let jumpToStreamEntry: (id: string) => void = () => undefined
  let toastTimeout: ReturnType<typeof setTimeout> | undefined

  const mode = createMemo(() => layoutMode(dimensions().width))
  const lowHeight = createMemo(() => dimensions().height < 20)
  const selectedScreen = () => props.state.view.selectedScreen
  const selectedScope = createMemo(() => selectScope(props.state))
  const allWorkItems = createMemo(() => buildWorkflowItems(props.state))
  const selectedItem = createMemo(() => itemForSelection(props.state, allWorkItems()))
  const workItems = createMemo(() =>
    allWorkItems().filter((item) => visibleForFilter(item, filter())),
  )
  const selectedScopes = createMemo(() => {
    const item = selectedItem()
    if (!item) return []
    return item.candidateId ? candidateScopes(props.state, item.candidateId) :
      [props.state.scopes[item.scopeId]].filter((scope): scope is ScopeState => scope !== undefined)
  })
  const selectedOperations = createMemo(() => operationsForScopes(props.state, selectedScopes()))
  const scopedLog = createMemo<LogEntry[]>(() => {
    const scopeIds = new Set(selectedScopes().map((scope) => scope.id))
    return props.state.diagnostics
      .filter(
        (diagnostic) =>
          diagnostic.level === "info" &&
          diagnostic.source === "protocol" &&
          diagnostic.scopeId !== null &&
          scopeIds.has(diagnostic.scopeId),
      )
      .map((diagnostic) => ({
        id: diagnostic.id,
        timestamp: timestamp(diagnostic.timestamp),
        kind: "LOG",
        name: typeof diagnostic.details.logger === "string" ? diagnostic.details.logger : "log",
        status: "info",
        message: diagnostic.message,
      }))
  })
  const operations = createMemo<LogEntry[]>(() => {
    const structured = selectedOperations().map((operation) => ({
      id: operation.id,
      timestamp: timestamp(operation.startedAt),
      kind: operation.kind.toUpperCase(),
      name: operation.name,
      status: operation.status,
      elapsedSeconds: operation.elapsedSeconds || undefined,
      message: operation.message,
    }))
    const merged = [...structured, ...scopedLog()]
      .sort((left, right) => left.timestamp.localeCompare(right.timestamp))
      .slice(-MAX_RENDERED_ENTRIES)
    // Every scope now carries its own bridged log entries (see the Python
    // ScopedEventLogHandler); the raw stderr tail is only a fallback for the
    // rare line logged before any scope exists (startup) or outside logging
    // entirely (tracebacks), so it must never duplicate what a scope already has.
    if (merged.length > 0) return merged
    // A queued candidate genuinely has nothing yet — showing the global
    // stderr tail here would make every queued candidate look identical,
    // since none of it is actually about that specific candidate.
    if (selectedItem()?.candidateId) return []
    const backend = props.state.diagnostics
      .filter(
        (diagnostic) =>
          diagnostic.source === "stderr" &&
          diagnostic.level === "info" &&
          diagnostic.scopeId === null &&
          !/^=+$/.test(backendMessage(diagnostic.message).trim()),
      )
      .slice(-200)
      .map((diagnostic) => ({
        id: diagnostic.id,
        timestamp: timestamp(diagnostic.timestamp),
        kind: "LOG",
        name: "backend",
        status: "info",
        message: backendMessage(diagnostic.message),
      }))
    return backend
  })
  const errors = createMemo<ErrorEntry[]>(() =>
    props.state.diagnostics
      .filter((diagnostic) => {
        if (diagnostic.level === "info") return false
        const item = selectedItem()
        if (!item) return diagnostic.scopeId === null
        if (!item.candidateId) {
          return diagnostic.scopeId === item.scopeId || diagnostic.scopeId === null
        }
        return selectedScopes().some((scope) => scope.id === diagnostic.scopeId)
      })
      .slice(-MAX_RENDERED_ENTRIES)
      .map((diagnostic) => ({
      id: diagnostic.id,
      timestamp: timestamp(diagnostic.timestamp),
      scope: diagnostic.scopeId ?? "backend",
      errorType: diagnostic.source === "stderr" ? "stderr" : diagnostic.level,
      message: diagnostic.message,
      failureCategory:
        typeof diagnostic.details.failure_category === "string"
          ? diagnostic.details.failure_category
          : undefined,
      checkpointPath:
        typeof diagnostic.details.checkpoint_path === "string"
          ? diagnostic.details.checkpoint_path
          : undefined,
      stackTrace:
        typeof diagnostic.details.stack_trace === "string"
          ? diagnostic.details.stack_trace
          : undefined,
      })),
  )
  // Compared by contents, not array identity. `selectedScopes()` rebuilds on
  // every event (its inputs are fresh objects each time), so an identity-
  // compared memo here handed a "new" path list to the effect below on every
  // event and made it re-read every artifact off disk continuously, even
  // though the paths themselves change only a handful of times per run.
  const artifactPaths = createMemo(
    () => [...new Set(selectedScopes().flatMap((scope) => scope.artifactPaths))],
    undefined,
    { equals: (before, after) =>
        before.length === after.length && before.every((path, index) => path === after[index]) },
  )
  const resultArtifactPaths = createMemo(() =>
    filterResultArtifactPaths(artifactPaths(), selectedScopes()),
  )
  const [artifacts, setArtifacts] = createSignal<ArtifactValue[]>([])
  const [auditPairs, setAuditPairs] = createSignal<{
    llm: Map<string, AuditPair>
    tool: Map<string, AuditPair>
  }>({ llm: new Map(), tool: new Map() })
  const streamEntries = createMemo<StreamEntry[]>(() =>
    selectedOperations()
      .slice(-MAX_RENDERED_ENTRIES)
      .map((operation) => {
        const audited = (operation.kind === "llm" ? auditPairs().llm : auditPairs().tool).get(
          operation.id,
        )
        const eventPair = audited ? undefined : pairEventBackedToolOperation(operation)
        return {
          id: operation.id,
          kind: operation.kind,
          name: operation.name,
          status: operation.status,
          pair: audited ?? eventPair,
        }
      }),
  )
  // Call counts, token totals and the model/endpoint in use are all
  // maintained incrementally by the reducer now (see LiveTotals). They used
  // to be memos that scanned the entire operations map, which meant three
  // full passes over the run's whole call history on every incoming event.
  const activeOperationCount = createMemo(() => props.state.runningOperationIds.length)
  // Reuses the same nowTick signal as liveElapsedSeconds so still-running
  // rows' bars grow in step with the rest of the live Summary tab.
  const ganttRows = createMemo(() => buildGanttRows(props.state, nowTick()))
  const activeCandidateCount = createMemo(() => {
    const scopesByCandidate = groupScopesByCandidate(props.state)
    return props.state.candidateOrder.filter((id) =>
      scopesByCandidate.get(id)?.some((scope) => scope.status === "running"),
    ).length
  })
  const phase = createMemo(() => {
    if (props.state.run.status === "failed") return "Run failed"
    if (props.state.run.status === "completed") return "Analysis complete"
    if (activeCandidateCount() > 0 && props.state.run.candidateTotal > 0) {
      return `Analyzing ${activeCandidateCount()} candidates`
    }
    const activeScope = [...props.state.scopeOrder]
      .reverse()
      .map((id) => props.state.scopes[id])
      .find((scope) => scope?.status === "running")
    return activeScope?.name ?? props.state.run.currentPhase ?? "Initializing"
  })

  const showList = () => mode() !== "narrow" || selectedScreen() === "scopes"
  const showDetail = () => mode() !== "narrow" || selectedScreen() === "detail"
  const showReviewAction = () => reviewQueue().length > 0
  const actionCount = () =>
    Number(mode() === "narrow" && selectedScreen() === "detail") +
    Number(showReviewAction()) +
    Number(mode() !== "narrow") +
    1 + // Theme toggle is always present
    1
  const focusOrder = createMemo(() => {
    const actionFocus = Array.from({ length: actionCount() }, (_value, index) => index + 3)
    if (mode() !== "narrow") return [0, 1, 2, ...actionFocus]
    if (selectedScreen() === "scopes") return [0, ...actionFocus]
    return [1, 2, ...actionFocus]
  })

  createEffect(() => {
    const nextMode = mode()
    props.setState("view", "layoutMode", nextMode)
    if (nextMode !== "narrow") props.setState("view", "selectedScreen", "scopes")
  })
  createEffect(() => {
    const first = allWorkItems()[0]
    if (props.state.view.selectedScopeId === null && first) {
      props.setState("view", "selectedScopeId", first.scopeId)
    }
  })
  createEffect(() => {
    operations().length
    if (!logsAtBottom()) setNewEventCount((count) => count + 1)
  })
  createEffect(() => {
    const paths = [...artifactPaths()]
    void readArtifacts(paths, props.state.run.outputDir).then(setArtifacts)
  })
  // Re-read the audit NDJSON only when a call in the current selection has
  // actually started or finished — those are the only two moments a record
  // is appended to those files. Keying this off `lastSequence` instead meant
  // re-reading and re-parsing both files (which reach tens of MB on a real
  // run, since they hold full prompts and responses) on literally every
  // backend event, blocking the loop that draws and scrolls the Full Log tab.
  const auditReadKey = createMemo<{ dir: string; started: number; settled: number } | null>(
    () => {
      if (props.state.view.selectedTab !== "stream") return null
      const dir = props.state.run.outputDir
      if (!dir) return null
      const operations = selectedOperations()
      return {
        dir,
        started: operations.length,
        settled: operations.filter((operation) => operation.status !== "running").length,
      }
    },
    null,
    {
      equals: (before, after) =>
        before !== null &&
        after !== null &&
        before.dir === after.dir &&
        before.started === after.started &&
        before.settled === after.settled,
    },
  )
  createEffect(() => {
    const key = auditReadKey()
    if (key === null) return
    void readAuditPairs(key.dir).then(setAuditPairs)
  })

  const selectScopeId = (id: string, open: boolean) => {
    const item = allWorkItems().find((candidate) => candidate.id === id)
    if (!item) return
    props.setState("view", "selectedScopeId", item.scopeId)
    if (open && mode() === "narrow") {
      props.setState("view", "selectedScreen", "detail")
      setFocusIndex(1)
    }
  }
  const backToList = () => {
    props.setState("view", "selectedScreen", "scopes")
    setFocusIndex(0)
  }
  const cycleFilter = () => {
    const index = filters.indexOf(filter())
    setFilter(filters[(index + 1) % filters.length] ?? "All")
  }
  const requestStop = () => {
    props.setState("view", "dialog", "confirm-stop")
    setDialogChoice("cancel")
  }
  const confirmStop = async () => {
    props.setState("view", "dialog", null)
    await props.stopBackend()
  }
  const jump = () => {
    // Scroll whichever tab is currently visible to its own bottom, rather
    // than force-switching to Activity — Result/Full Log/Issues each keep
    // their own scroll position and should jump in place.
    const tab = props.state.view.selectedTab
    queueMicrotask(() => jumpByTab[tab]())
    if (tab === "logs") {
      setNewEventCount(0)
      setLogsAtBottom(true)
    }
  }
  // Summary is live stats, not a scrolling log — it has no jump target
  // (jumpByTab.summary is a no-op), so the floating button has nothing to
  // do there and should stay hidden. Every other tab now reports its own
  // "already at the bottom" signal back from its scrollbox (same mechanism
  // as logsAtBottom), so the button hides consistently everywhere instead
  // of only on Activity.
  const showJumpButton = createMemo(() =>
    shouldShowJumpButton(props.state.view.selectedTab, showDetail(), {
      logs: logsAtBottom(),
      stream: streamAtBottom(),
      output: outputAtBottom(),
      errors: errorsAtBottom(),
      summary: true,
    }),
  )

  const showToast = (message: string) => {
    props.setState("view", "toast", message)
    if (toastTimeout) clearTimeout(toastTimeout)
    toastTimeout = setTimeout(() => props.setState("view", "toast", null), 1500)
  }

  const reviewItem = () => reviewQueue()[reviewIndex()]
  const reviewRemaining = () =>
    reviewQueue().filter((item) => reviewChoices()[item.candidateId] === undefined).length

  const saveReviewDecisions = async () => {
    const outputDir = props.state.run.outputDir
    if (outputDir === null) return
    const records = buildReviewDecisions(reviewQueue(), reviewChoices())
    if (records.length === 0) {
      props.setState("view", "dialog", null)
      showToast("No decision recorded")
      return
    }
    const path = resolve(outputDir, "review-decisions.json")
    try {
      await Bun.write(path, serializeReviewDecisions(records))
    } catch (error) {
      props.setState("view", "dialog", null)
      showToast(error instanceof Error ? error.message : String(error))
      return
    }
    setReviewSaved(path)
    setReviewOption(0)
    props.setState("view", "dialog", "review-done")
  }

  // Esc leaves the queue open rather than discarding it, but the answers already
  // given are written out: a reviewer who ruled on four candidates and stepped
  // away should not come back to nothing.
  const closeReview = () => {
    if (buildReviewDecisions(reviewQueue(), reviewChoices()).length === 0) {
      props.setState("view", "dialog", null)
      return
    }
    void saveReviewDecisions()
  }

  const advanceReview = () => {
    setReviewOption(0)
    setReviewMode("decide")
    const next = nextUndecidedIndex(reviewQueue(), reviewChoices(), reviewIndex() + 1)
    if (next >= 0) {
      setReviewIndex(next)
      return
    }
    void saveReviewDecisions()
  }

  const chooseReview = (choice: ReviewOptionValue) => {
    const item = reviewItem()
    if (!item) return
    if (choice === "WRITE_NOTE") {
      setReviewMode("note")
      return
    }
    setReviewChoices((current) => ({
      ...current,
      [item.candidateId]: { decision: choice },
    }))
    advanceReview()
  }

  const submitReviewNote = (note: string) => {
    const item = reviewItem()
    if (!item) return
    setReviewChoices((current) => ({
      ...current,
      [item.candidateId]: { decision: "NEEDS_EVIDENCE", note: note.trim() },
    }))
    advanceReview()
  }

  // Skipping moves past the candidate without inventing an answer for it. The
  // backend reports an unanswered candidate as unreviewed, which is what it is.
  const skipReview = () => {
    setReviewOption(0)
    setReviewMode("decide")
    const next = reviewIndex() + 1
    if (next < reviewQueue().length) setReviewIndex(next)
    else advanceReview()
  }

  const openReview = () => {
    const next = nextUndecidedIndex(reviewQueue(), reviewChoices())
    setReviewIndex(next >= 0 ? next : 0)
    setReviewOption(0)
    setReviewMode("decide")
    props.setState("view", "dialog", "review")
  }

  const copyFinalizeCommand = () => {
    void copyText(renderer, finalizeCommand(props.state.run))
      .then(() => showToast("Finalize command copied"))
      .finally(() => props.setState("view", "dialog", null))
  }

  // The queue is written once the run finishes, so it is read once, on the way
  // out — asking for it while candidates are still landing would read a file
  // that does not exist yet.
  let reviewQueueRequested = false
  createEffect(() => {
    if (props.state.run.status !== "completed") return
    const outputDir = props.state.run.outputDir
    if (outputDir === null || reviewQueueRequested) return
    reviewQueueRequested = true
    void readReviewQueue(outputDir)
      .then((items) => {
        if (items.length === 0) return
        setReviewQueue(items)
        openReview()
      })
      .catch((error: unknown) => {
        showToast(error instanceof Error ? error.message : String(error))
      })
  })

  useSelectionHandler((selection) => {
    const text = selection.getSelectedText()
    if (!text) return
    void copyText(renderer, text)
      .then(() => showToast("Copied"))
      .finally(() => renderer.clearSelection())
  })

  useKeyboard((key) => {
    // The review dialogs register their own key handler, so the dashboard must
    // not also act on the same press — "q" would quit mid-review.
    if (props.state.view.dialog === "review" || props.state.view.dialog === "review-done") return
    if (props.state.view.dialog === "confirm-stop") {
      if (key.name === "escape") props.setState("view", "dialog", null)
      else if (key.name === "tab" || key.name === "left" || key.name === "right") {
        setDialogChoice((choice) => (choice === "cancel" ? "confirm" : "cancel"))
      } else if (key.name === "return" || key.name === "linefeed") {
        if (dialogChoice() === "confirm") void confirmStop()
        else props.setState("view", "dialog", null)
      }
      return
    }
    if (key.name === "tab") {
      const delta = key.shift ? -1 : 1
      const order = focusOrder()
      const current = Math.max(0, order.indexOf(focusIndex()))
      setFocusIndex(order[(current + delta + order.length) % order.length] ?? order[0] ?? 0)
      return
    }
    if ((key.name === "return" || key.name === "linefeed") && focusIndex() >= 3) {
      // Must stay in the same order as ActionBar's own list: the focus index is
      // the only thing tying a rendered button to the action Enter runs.
      const actions = [
        ...(mode() === "narrow" && selectedScreen() === "detail"
          ? [backToList]
          : []),
        ...(showReviewAction() ? [openReview] : []),
        ...(mode() !== "narrow" ? [cycleFilter] : []),
        toggleTheme,
        ...(props.state.run.status === "running" ? [requestStop] : [props.exitTui ?? (() => undefined)]),
      ]
      actions[focusIndex() - 3]?.()
    }
    if (key.name === "q" && props.state.run.status !== "running") props.exitTui?.()
  })

  return (
    <box width="100%" height="100%" flexDirection="column" backgroundColor={theme.background}>
      <RunHeader
        status={props.state.run.status}
        phase={phase()}
        completed={props.state.run.candidateCompleted}
        total={props.state.run.candidateTotal}
        elapsedSeconds={liveElapsedSeconds()}
        compact={lowHeight()}
        activeOperations={activeOperationCount()}
        issueCount={props.state.totals.issueCount}
      />
      <box flexGrow={1} flexDirection="row" minHeight={1}>
          <box
            id="sidebar"
            visible={showList()}
            width={!showList() ? 0 : mode() === "wide" ? 44 : mode() === "compact" ? 34 : "100%"}
            flexDirection="column"
            backgroundColor={theme.surface}
            border={mode() !== "narrow" ? ["right"] : undefined}
            borderColor={focusIndex() === 0 ? theme.accent : theme.border}
          >
            <WorkUnitList
              items={workItems()}
              selectedId={selectedItem()?.id}
              focused={focusIndex() === 0}
              showDescriptions={!lowHeight()}
              summary={`${props.state.run.candidateTotal} total  ·  ${activeCandidateCount()} active`}
              onChange={(id) => selectScopeId(id, false)}
              onOpen={(id) => selectScopeId(id, true)}
            />
          </box>
          <box
            id="detail-pane"
            visible={showDetail()}
            flexGrow={showDetail() ? 1 : 0}
            flexDirection="column"
            minWidth={showDetail() ? 1 : 0}
          >
            <DetailHeader item={selectedItem()} compact={lowHeight()} />
            <DetailTabs
              value={tabNames[props.state.view.selectedTab]}
              focused={focusIndex() === 1}
              issueCount={errors().length}
              onChange={(tab) => props.setState("view", "selectedTab", tabValues[tab])}
            />
            <box flexGrow={1} paddingLeft={1} paddingRight={1} minHeight={1}>
              <box
                visible={props.state.view.selectedTab === "logs"}
                flexGrow={props.state.view.selectedTab === "logs" ? 1 : 0}
              >
                  <LogView
                    scopeKey={selectedScope()?.id}
                    entries={operations()}
                    focused={focusIndex() === 2}
                    restoreOffset={
                      selectedScope()
                        ? props.state.view.detailScrollByScopeAndTab[`${selectedScope()!.id}:logs`]
                        : undefined
                    }
                    onScrollState={(offset, atBottom) => {
                      setLogsAtBottom(atBottom)
                      if (selectedScope()) {
                        props.setState(
                          "view",
                          "detailScrollByScopeAndTab",
                          `${selectedScope()!.id}:logs`,
                          offset,
                        )
                      }
                    }}
                    registerJump={(value) => {
                      jumpByTab.logs = value
                    }}
                    onOpenInFullLog={(id) => {
                      setFocusedStreamEntryId(id)
                      props.setState("view", "selectedTab", "stream")
                      // Deferred a tick — the target box was just switched
                      // from hidden to visible in this same call, and
                      // scrolling to it before its layout has settled from
                      // that visibility change computes the wrong offset
                      // (landing at the top instead of the target entry).
                      queueMicrotask(() => jumpToStreamEntry(id))
                    }}
                  />
              </box>
              <box
                visible={props.state.view.selectedTab === "stream"}
                flexGrow={props.state.view.selectedTab === "stream" ? 1 : 0}
              >
                  <StreamView
                    entries={streamEntries()}
                    focusedId={focusedStreamEntryId()}
                    registerJump={(value) => {
                      jumpByTab.stream = value
                    }}
                    registerFocusJump={(value) => {
                      jumpToStreamEntry = value
                    }}
                    onScrollState={(_offset, atBottom) => setStreamAtBottom(atBottom)}
                  />
              </box>
              <box
                visible={props.state.view.selectedTab === "output"}
                flexGrow={props.state.view.selectedTab === "output" ? 1 : 0}
              >
                  <OutputView
                    output={artifacts().filter((artifact) => resultArtifactPaths().includes(artifact.path))}
                    candidateId={selectedItem()?.candidateId}
                    registerJump={(value) => {
                      jumpByTab.output = value
                    }}
                    onScrollState={(_offset, atBottom) => setOutputAtBottom(atBottom)}
                  />
              </box>
              <box
                visible={props.state.view.selectedTab === "errors"}
                flexGrow={props.state.view.selectedTab === "errors" ? 1 : 0}
              >
                  <ErrorView
                    errors={errors()}
                    registerJump={(value) => {
                      jumpByTab.errors = value
                    }}
                    onScrollState={(_offset, atBottom) => setErrorsAtBottom(atBottom)}
                  />
              </box>
              <box
                visible={props.state.view.selectedTab === "summary"}
                flexGrow={props.state.view.selectedTab === "summary" ? 1 : 0}
              >
                  <RunSummaryView
                    status={props.state.run.status}
                    phase={phase()}
                    elapsedSeconds={liveElapsedSeconds()}
                    candidateTotal={props.state.run.candidateTotal}
                    candidateCompleted={props.state.run.candidateCompleted}
                    activeCandidates={activeCandidateCount()}
                    activeOperations={activeOperationCount()}
                    issueCount={props.state.totals.issueCount}
                    liveLlmCalls={props.state.totals.llmCalls}
                    liveToolCalls={props.state.totals.toolCalls}
                    model={props.state.totals.model}
                    baseUrl={props.state.totals.baseUrl}
                    liveInputTokens={props.state.totals.inputTokens}
                    liveOutputTokens={props.state.totals.outputTokens}
                    liveCachedTokens={props.state.totals.cachedTokens}
                    qualityScore={props.state.run.qualityScore}
                    findingCount={props.state.run.findingCount}
                    llmUsage={props.state.run.llmUsage}
                    ganttRows={ganttRows()}
                  />
              </box>
            </box>
          </box>
      </box>
      <ActionBar
        narrow={mode() === "narrow"}
        showBack={mode() === "narrow" && selectedScreen() === "detail"}
        filter={filter()}
        focusIndex={Math.max(-1, focusIndex() - 3)}
        onCycleFilter={cycleFilter}
        onToggleTheme={toggleTheme}
        onStop={requestStop}
        onBack={backToList}
        running={props.state.run.status === "running"}
        onExit={props.exitTui ?? (() => undefined)}
        showReview={showReviewAction()}
        reviewLabel={reviewRemaining() > 0 ? `Review ${reviewRemaining()}` : "Review again"}
        onReview={openReview}
      />
        <ConfirmDialog
          visible={props.state.view.dialog === "confirm-stop"}
          focusedAction={dialogChoice()}
          onCancel={() => props.setState("view", "dialog", null)}
          onConfirm={() => void confirmStop()}
        />
        {props.state.view.dialog === "review" && reviewItem() ? (
          <ReviewDialog
            item={reviewItem()!}
            position={reviewIndex() + 1}
            total={reviewQueue().length}
            focusedOption={reviewOption()}
            mode={reviewMode()}
            onFocusOption={setReviewOption}
            onChoose={chooseReview}
            onSubmitNote={submitReviewNote}
            onSkip={skipReview}
            onClose={closeReview}
          />
        ) : null}
        {props.state.view.dialog === "review-done" ? (
          <ReviewDoneDialog
            summary={reviewSummary(buildReviewDecisions(reviewQueue(), reviewChoices()))}
            path={reviewSaved()}
            command={finalizeCommand(props.state.run)}
            focusedOption={reviewOption()}
            onFocusOption={setReviewOption}
            onCopy={copyFinalizeCommand}
            onClose={() => props.setState("view", "dialog", null)}
          />
        ) : null}
        <box
          visible={showJumpButton()}
          position="absolute"
          right={2}
          bottom={3}
          backgroundColor={theme.accent}
          paddingLeft={1}
          paddingRight={1}
          onMouseDown={jump}
        >
          <text fg={theme.accentText}>
            {newEventCount() > 0 ? `${newEventCount()} new · Jump to latest ↓` : "Jump to latest ↓"}
          </text>
        </box>
        <box
          visible={props.state.view.toast !== null}
          position="absolute"
          right={1}
          bottom={1}
          backgroundColor={theme.surfaceRaised}
          paddingLeft={1}
          paddingRight={1}
        >
          <text fg={theme.success}>{props.state.view.toast ?? ""}</text>
        </box>
    </box>
  )
}

export function App() {
  const store = createFrontendStore()
  const renderer = useRenderer()
  let backend: BackendHandle | undefined

  const pending: BackendUpdate[] = []
  let flushTimer: ReturnType<typeof setTimeout> | undefined
  const flushUpdates = () => {
    if (flushTimer !== undefined) {
      clearTimeout(flushTimer)
      flushTimer = undefined
    }
    if (pending.length === 0) return
    applyBackendUpdates(store, pending.splice(0, pending.length))
  }
  const queueUpdate = (update: BackendUpdate) => {
    pending.push(update)
    if (flushTimer === undefined) flushTimer = setTimeout(flushUpdates, UPDATE_FLUSH_INTERVAL_MS)
  }
  onCleanup(() => {
    if (flushTimer !== undefined) clearTimeout(flushTimer)
  })

  onMount(() => {
    try {
      backend = startBackend(process.argv.slice(2), {
        onEvent: (event) => queueUpdate({ kind: "event", event }),
        onDiagnostic: (line) => queueUpdate({ kind: "stderr", line }),
        onProtocolError: (error) => queueUpdate({ kind: "stderr", line: error.message }),
        onExit: (exitCode) => {
          flushUpdates()
          if (exitCode === 0) {
            store.setState("run", "status", "completed")
            const reportScope = [...store.state.scopeOrder]
              .reverse()
              .map((id) => store.state.scopes[id])
              .find((scope) => scope?.artifactPaths.some((path) => path === "tui-result.json"))
            if (reportScope) {
              store.setState("view", "selectedScopeId", reportScope.id)
              store.setState("view", "selectedTab", "output")
            }
            return
          }
          store.setState("run", "status", exitCode === 130 ? "cancelled" : "failed")
          if (exitCode === 130) return
          store.setState("view", "selectedTab", "errors")
          applyBackendUpdates(store, [{
            kind: "stderr",
            line: `[ERROR] Backend exited with code ${exitCode}. Press q or choose Exit.`,
          }])
        },
      })
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      applyBackendUpdates(store, [{ kind: "stderr", line: message }])
      store.setState("run", "status", "failed")
    }
  })

  return (
    <Dashboard
      state={store.state}
      setState={store.setState}
      stopBackend={() => backend?.stop()}
      exitTui={() => renderer.destroy()}
    />
  )
}
