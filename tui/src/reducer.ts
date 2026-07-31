import { batch } from "solid-js";
import { reconcile, unwrap } from "solid-js/store";

import type { EventData, EventEnvelope, JsonValue } from "./protocol";
import type {
  CandidateState,
  DiagnosticState,
  FrontendState,
  FrontendStore,
  LiveTotals,
  LlmUsageSummary,
  OperationState,
  ScopeState,
} from "./state";

const TERMINAL_CANDIDATE_STATES = new Set([
  "verified",
  "rejected",
  "insufficient",
  "agent_error",
]);

function stringValue(value: JsonValue | undefined): string | null {
  return typeof value === "string" ? value : null;
}

function numberValue(value: JsonValue | undefined): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function integerValue(value: JsonValue | undefined): number | null {
  const number = numberValue(value);
  return number !== null && Number.isInteger(number) ? number : null;
}

function llmUsageValue(value: JsonValue | undefined): LlmUsageSummary | null {
  if (value === undefined || value === null || typeof value !== "object" || Array.isArray(value)) {
    return null;
  }
  const record = value as Record<string, JsonValue>;
  return {
    calls: integerValue(record.calls) ?? 0,
    promptTokens: integerValue(record.prompt_tokens) ?? 0,
    completionTokens: integerValue(record.completion_tokens) ?? 0,
    totalTokens: integerValue(record.total_tokens) ?? 0,
    cachedPromptTokens: integerValue(record.cached_prompt_tokens) ?? 0,
    reasoningTokens: integerValue(record.reasoning_tokens) ?? 0,
  };
}

function tokenValue(details: EventData | null, key: string): number {
  const value = details?.[key];
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

/** An operation's `details` accumulate across its own started/progress/
 * completed events, so a run-wide token total has to add the DELTA between
 * an operation's previous and next details. Adding the raw value on every
 * event would count the same tokens once per event the operation emits. */
function totalsForOperation(
  totals: LiveTotals,
  previousDetails: EventData | null,
  nextDetails: EventData,
): LiveTotals {
  const delta = (key: string): number =>
    tokenValue(nextDetails, key) - tokenValue(previousDetails, key);
  return {
    ...totals,
    inputTokens: totals.inputTokens + delta("input_tokens"),
    outputTokens: totals.outputTokens + delta("output_tokens"),
    cachedTokens: totals.cachedTokens + delta("cached_tokens"),
    model: stringValue(nextDetails.model) || totals.model,
    baseUrl: stringValue(nextDetails.base_url) || totals.baseUrl,
  };
}

function scopeFromEvent(event: EventEnvelope, createdOrder: number): ScopeState {
  return {
    id: event.scope_id,
    parentId: event.parent_scope_id,
    candidateId: event.candidate_id,
    group: event.group,
    name: stringValue(event.data.name) ?? (event.message || event.scope_id),
    stage: stringValue(event.data.stage),
    round: integerValue(event.data.round),
    frontierRound: integerValue(event.data.frontier_round),
    status: event.status,
    createdOrder,
    startedAt: null,
    completedAt: null,
    elapsedSeconds: 0,
    operationIds: [],
    artifactPaths: [],
    artifactTypes: {},
    errorCount: 0,
    warningCount: 0,
  };
}

function ensureScope(state: FrontendState, event: EventEnvelope): ScopeState {
  return state.scopes[event.scope_id] ?? scopeFromEvent(event, state.scopeOrder.length);
}

function operationName(event: EventEnvelope): string {
  // Operation payloads vary by the explicitly documented kind at this protocol boundary.
  return (
    stringValue(event.data.name) ??
    stringValue(event.data.tool_name) ??
    stringValue(event.data.agent_role) ??
    event.message
  );
}

function updateRun(state: FrontendState, event: EventEnvelope): FrontendState {
  const run = { ...state.run, runId: event.run_id };
  switch (event.name) {
    case "run.started":
      Object.assign(run, {
        status: "running" as const,
        startedAt: event.timestamp,
        beforeBinary: stringValue(event.data.before_binary),
        afterBinary: stringValue(event.data.after_binary),
        outputDir: stringValue(event.data.output_dir),
      });
      break;
    case "run.phase":
      run.currentPhase = stringValue(event.data.phase) ?? event.message;
      run.frontierRound = integerValue(event.data.frontier_round) ?? run.frontierRound;
      break;
    case "run.completed":
    case "run.failed":
    case "run.cancelled":
      run.status = event.status;
      run.completedAt = event.timestamp;
      run.elapsedSeconds = numberValue(event.data.elapsed_seconds) ?? run.elapsedSeconds;
      break;
  }
  return { ...state, run };
}

function updateScope(state: FrontendState, event: EventEnvelope): FrontendState {
  const existing = state.scopes[event.scope_id];
  const scope = { ...ensureScope(state, event) };
  let scopeOrder = state.scopeOrder;
  if (existing === undefined) {
    scopeOrder = [...scopeOrder, scope.id];
  }

  scope.parentId = event.parent_scope_id;
  scope.candidateId = event.candidate_id;
  scope.group = event.group;
  scope.name =
    stringValue(event.data.name) ??
    (event.name === "scope.created" && event.message ? event.message : scope.name);
  scope.stage = stringValue(event.data.stage) ?? scope.stage;
  scope.round = integerValue(event.data.round) ?? scope.round;
  scope.frontierRound = integerValue(event.data.frontier_round) ?? scope.frontierRound;
  scope.status = event.status;
  scope.elapsedSeconds = numberValue(event.data.elapsed_seconds) ?? scope.elapsedSeconds;
  if (event.name === "scope.started") {
    scope.startedAt = event.timestamp;
  }
  if (["scope.completed", "scope.failed", "scope.skipped"].includes(event.name)) {
    scope.completedAt = event.timestamp;
  }
  return { ...state, scopes: { ...state.scopes, [scope.id]: scope }, scopeOrder };
}

function updateCandidate(state: FrontendState, event: EventEnvelope): FrontendState {
  const candidateId = event.candidate_id ?? stringValue(event.data.candidate_id);
  if (candidateId === null) {
    return addProtocolDiagnostic(state, event, "warning", "Candidate event has no candidate ID");
  }

  const previous = state.candidates[candidateId];
  const nextStatus = stringValue(event.data.new_state) ?? stringValue(event.data.state) ?? event.status;
  const candidate: CandidateState = previous === undefined
    ? {
        id: candidateId,
        functionName: stringValue(event.data.function_name) ?? candidateId,
        beforeAddress: stringValue(event.data.before_address) ?? "",
        afterAddress: stringValue(event.data.after_address) ?? "",
        similarity: numberValue(event.data.similarity),
        confidence: numberValue(event.data.confidence),
        origin: stringValue(event.data.origin) === "frontier" ? "frontier" : "initial",
        order: integerValue(event.data.order) ?? state.candidateOrder.length,
        frontierRound: integerValue(event.data.frontier_round),
        status: nextStatus,
      }
    : { ...previous, status: nextStatus };

  const candidateOrder = previous === undefined
    ? [...state.candidateOrder, candidateId]
    : state.candidateOrder;
  const wasCompleted = previous !== undefined && TERMINAL_CANDIDATE_STATES.has(previous.status);
  const isCompleted = TERMINAL_CANDIDATE_STATES.has(candidate.status);
  const completedDelta = Number(isCompleted) - Number(wasCompleted);
  return {
    ...state,
    candidates: { ...state.candidates, [candidateId]: candidate },
    candidateOrder,
    run: {
      ...state.run,
      candidateTotal: candidateOrder.length,
      candidateCompleted: state.run.candidateCompleted + completedDelta,
      frontierRound: candidate.frontierRound ?? state.run.frontierRound,
    },
  };
}

function startOperation(state: FrontendState, event: EventEnvelope): FrontendState {
  if (event.operation_id === null) {
    return addProtocolDiagnostic(state, event, "warning", "Operation start has no operation ID");
  }
  const scope = { ...ensureScope(state, event) };
  const isNewScope = state.scopes[scope.id] === undefined;
  const isNewOperation = state.operations[event.operation_id] === undefined;
  if (isNewOperation) {
    scope.operationIds = [...scope.operationIds, event.operation_id];
  }
  const previous = state.operations[event.operation_id];
  const operation: OperationState = {
    id: event.operation_id,
    scopeId: event.scope_id,
    kind: stringValue(event.data.kind) ?? "operation",
    name: operationName(event),
    status: "running",
    startedAt: event.timestamp,
    elapsedSeconds: 0,
    message: event.message,
    details: event.data,
  };
  let totals = totalsForOperation(state.totals, previous?.details ?? null, operation.details);
  if (isNewOperation) {
    totals = {
      ...totals,
      llmCalls: totals.llmCalls + (operation.kind === "llm" ? 1 : 0),
      toolCalls: totals.toolCalls + (operation.kind === "tool" ? 1 : 0),
    };
  }
  const wasRunning = previous !== undefined && previous.status === "running";
  return {
    ...state,
    scopes: { ...state.scopes, [scope.id]: scope },
    scopeOrder: isNewScope ? [...state.scopeOrder, scope.id] : state.scopeOrder,
    operations: { ...state.operations, [operation.id]: operation },
    runningOperationIds: wasRunning
      ? state.runningOperationIds
      : [...state.runningOperationIds, operation.id],
    totals,
  };
}

function finishOperation(state: FrontendState, event: EventEnvelope): FrontendState {
  const operationId = event.operation_id;
  const previous = operationId === null ? undefined : state.operations[operationId];
  if (operationId === null || previous === undefined) {
    return addProtocolDiagnostic(
      state,
      event,
      "warning",
      `Unpaired operation completion: ${event.operation_id ?? "missing ID"}`,
    );
  }
  const operation: OperationState = {
    ...previous,
    status: event.name === "operation.failed" ? "failed" : "completed",
    elapsedSeconds: numberValue(event.data.elapsed_seconds) ?? previous.elapsedSeconds,
    message: event.message,
    details: { ...previous.details, ...event.data },
  };
  return {
    ...state,
    operations: { ...state.operations, [operation.id]: operation },
    runningOperationIds: state.runningOperationIds.filter((id) => id !== operation.id),
    totals: totalsForOperation(state.totals, previous.details, operation.details),
  };
}

/** The backend still emits live-streaming chunks as `operation.progress`
 * (core code, unchanged) — merge them into `details` so the protocol never
 * errors on an unrecognized-but-valid event, without any UI surfacing them. */
function progressOperation(state: FrontendState, event: EventEnvelope): FrontendState {
  const operationId = event.operation_id;
  const previous = operationId === null ? undefined : state.operations[operationId];
  if (operationId === null || previous === undefined) {
    return state;
  }
  const operation: OperationState = {
    ...previous,
    details: { ...previous.details, ...event.data },
  };
  return {
    ...state,
    operations: { ...state.operations, [operation.id]: operation },
    totals: totalsForOperation(state.totals, previous.details, operation.details),
  };
}

function registerArtifact(state: FrontendState, event: EventEnvelope): FrontendState {
  const path = stringValue(event.data.path);
  if (path === null) {
    return addProtocolDiagnostic(state, event, "warning", "Artifact event has no path");
  }
  const scope = { ...ensureScope(state, event) };
  const isNewScope = state.scopes[scope.id] === undefined;
  if (!scope.artifactPaths.includes(path)) {
    scope.artifactPaths = [...scope.artifactPaths, path];
  }
  const artifactType = stringValue(event.data.artifact_type);
  if (artifactType !== null) {
    scope.artifactTypes = { ...scope.artifactTypes, [path]: artifactType };
  }
  return {
    ...state,
    scopes: { ...state.scopes, [scope.id]: scope },
    scopeOrder: isNewScope ? [...state.scopeOrder, scope.id] : state.scopeOrder,
    run: {
      ...state.run,
      resultPath: event.name === "artifact.ready" ? path : state.run.resultPath,
    },
  };
}

function updateMetrics(state: FrontendState, event: EventEnvelope): FrontendState {
  return {
    ...state,
    run: {
      ...state.run,
      elapsedSeconds: numberValue(event.data.elapsed_seconds) ?? state.run.elapsedSeconds,
      candidateTotal: integerValue(event.data.candidate_total) ?? state.run.candidateTotal,
      candidateCompleted:
        integerValue(event.data.candidate_completed) ?? state.run.candidateCompleted,
      frontierRound: integerValue(event.data.frontier_round) ?? state.run.frontierRound,
      qualityScore: numberValue(event.data.quality_score) ?? state.run.qualityScore,
      findingCount: integerValue(event.data.finding_count) ?? state.run.findingCount,
      toolCalls: integerValue(event.data.tool_calls) ?? state.run.toolCalls,
      llmUsage: llmUsageValue(event.data.llm_usage) ?? state.run.llmUsage,
    },
  };
}

function diagnosticLevel(event: EventEnvelope): "info" | "warning" | "error" {
  if (event.name === "diagnostic.error") return "error";
  if (event.name === "diagnostic.warning") return "warning";
  return "info";
}

function addProtocolDiagnostic(
  state: FrontendState,
  event: EventEnvelope,
  level = diagnosticLevel(event),
  message = event.message,
): FrontendState {
  const diagnostic: DiagnosticState = {
    id: `protocol:${event.sequence}:${state.diagnostics.length}`,
    scopeId: event.scope_id || null,
    level,
    message,
    timestamp: event.timestamp,
    details: event.data,
    source: "protocol",
  };
  let scopes = state.scopes;
  let scopeOrder = state.scopeOrder;
  if (event.scope_id !== "") {
    const scope = { ...ensureScope(state, event) };
    if (state.scopes[scope.id] === undefined) scopeOrder = [...scopeOrder, scope.id];
    if (level === "error") scope.errorCount += 1;
    if (level === "warning") scope.warningCount += 1;
    scopes = { ...scopes, [scope.id]: scope };
  }
  return {
    ...state,
    scopes,
    scopeOrder,
    diagnostics: [...state.diagnostics, diagnostic],
    totals: {
      ...state.totals,
      issueCount: state.totals.issueCount + (level === "info" ? 0 : 1),
    },
  };
}

/** The only protocol-semantic transition function used by the frontend. */
export function reduceEvent(state: FrontendState, event: EventEnvelope): FrontendState {
  let next = updateRun(state, event);
  if (event.name.startsWith("scope.")) next = updateScope(next, event);
  else if (["candidate.registered", "candidate.state"].includes(event.name)) {
    next = updateCandidate(next, event);
  }
  else if (event.name === "operation.started") next = startOperation(next, event);
  else if (event.name === "operation.progress") next = progressOperation(next, event);
  else if (["operation.completed", "operation.failed"].includes(event.name)) {
    next = finishOperation(next, event);
  } else if (event.name === "artifact.ready") next = registerArtifact(next, event);
  else if (event.name === "metrics.updated") next = updateMetrics(next, event);
  else if (event.name.startsWith("diagnostic.")) next = addProtocolDiagnostic(next, event);
  return { ...next, lastSequence: event.sequence };
}

export type BackendUpdate =
  | { kind: "event"; event: EventEnvelope }
  | { kind: "stderr"; line: string };

const RECORD_KEYS = ["scopes", "operations", "candidates"] as const;

type RecordKey = (typeof RECORD_KEYS)[number];

function applyRecord(store: FrontendStore, key: RecordKey, next: FrontendState[RecordKey]): void {
  const previous = unwrap(store.state)[key] as Record<string, unknown>;
  if (previous === next) return;
  const setEntry = store.setState as unknown as (
    key: RecordKey,
    id: string,
    value: unknown,
  ) => void;
  for (const [id, value] of Object.entries(next)) {
    if (previous[id] === value) continue;
    setEntry(key, id, previous[id] === undefined ? value : reconcile(value as never));
  }
  for (const id of Object.keys(previous)) {
    if (!(id in next)) setEntry(key, id, undefined);
  }
}

export function applyBackendUpdates(
  store: FrontendStore,
  updates: readonly BackendUpdate[],
): void {
  if (updates.length === 0) return;
  const previous: FrontendState = unwrap(store.state);
  let next: FrontendState = previous;
  for (const update of updates) {
    next = update.kind === "event"
      ? reduceEvent(next, update.event)
      : appendStderrLine(next, update.line);
  }
  if (next === previous) return;
  batch(() => {
    for (const key of RECORD_KEYS) applyRecord(store, key, next[key]);
    if (next.diagnostics !== previous.diagnostics) {
      store.setState("diagnostics", next.diagnostics);
    }
    if (next.scopeOrder !== previous.scopeOrder) store.setState("scopeOrder", next.scopeOrder);
    if (next.candidateOrder !== previous.candidateOrder) {
      store.setState("candidateOrder", next.candidateOrder);
    }
    if (next.runningOperationIds !== previous.runningOperationIds) {
      store.setState("runningOperationIds", next.runningOperationIds);
    }
    if (next.run !== previous.run) store.setState("run", reconcile(next.run));
    if (next.totals !== previous.totals) store.setState("totals", reconcile(next.totals));
    if (next.view !== previous.view) store.setState("view", reconcile(next.view));
    if (next.lastSequence !== previous.lastSequence) {
      store.setState("lastSequence", next.lastSequence);
    }
  });
}

export function dispatchEvent(store: FrontendStore, event: EventEnvelope): void {
  applyBackendUpdates(store, [{ kind: "event", event }]);
}

export function appendStderrLine(state: FrontendState, line: string): FrontendState {
  const level = /\[(?:ERROR|CRITICAL)\]/i.test(line)
    ? "error"
    : /\[(?:WARN|WARNING)\]/i.test(line)
      ? "warning"
      : "info";
  const diagnostic: DiagnosticState = {
    id: `stderr:${state.diagnostics.length}`,
    scopeId: null,
    level,
    message: line,
    timestamp: new Date().toISOString(),
    details: {},
    source: "stderr",
  };
  return {
    ...state,
    diagnostics: [...state.diagnostics, diagnostic],
    totals: {
      ...state.totals,
      issueCount: state.totals.issueCount + (level === "info" ? 0 : 1),
    },
  };
}
