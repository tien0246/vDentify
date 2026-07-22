import { reconcile } from "solid-js/store";

import type { EventEnvelope, EventStatus, JsonValue } from "./protocol";
import type {
  CandidateState,
  DiagnosticState,
  FrontendState,
  FrontendStore,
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
  return {
    ...state,
    scopes: { ...state.scopes, [scope.id]: scope },
    scopeOrder: isNewScope ? [...state.scopeOrder, scope.id] : state.scopeOrder,
    operations: { ...state.operations, [operation.id]: operation },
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
  return { ...state, operations: { ...state.operations, [operation.id]: operation } };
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
  return { ...state, operations: { ...state.operations, [operation.id]: operation } };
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
  return { ...state, scopes, scopeOrder, diagnostics: [...state.diagnostics, diagnostic] };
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

export function dispatchEvent(store: FrontendStore, event: EventEnvelope): void {
  store.setState(reconcile(reduceEvent(store.state, event)));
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
    view: { ...state.view, stderrLines: [...state.view.stderrLines, line] },
  };
}

export function statusFromExitCode(code: number): EventStatus {
  return code === 0 ? "completed" : "failed";
}
