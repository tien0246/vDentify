import type { GanttRow } from "./components/types";
import type {
  CandidateState,
  DiagnosticState,
  FrontendState,
  OperationState,
  ScopeState,
} from "./state";

export interface ScopeGroup {
  key: string;
  label: string;
  scopes: ScopeState[];
}

export function selectScope(state: FrontendState, id = state.view.selectedScopeId): ScopeState | null {
  return id === null ? null : state.scopes[id] ?? null;
}

export function selectScopes(state: FrontendState): ScopeState[] {
  const query = state.view.filter.trim().toLocaleLowerCase();
  return state.scopeOrder
    .map((id) => state.scopes[id])
    .filter((scope): scope is ScopeState => scope !== undefined)
    .filter((scope) => {
      if (query === "") return true;
      const candidate = scope.candidateId === null ? null : state.candidates[scope.candidateId];
      return [scope.name, scope.stage, scope.candidateId, candidate?.functionName]
        .filter((value): value is string => typeof value === "string")
        .some((value) => value.toLocaleLowerCase().includes(query));
    });
}

export function selectOperationsForScope(
  state: FrontendState,
  scopeId: string | null,
): OperationState[] {
  if (scopeId === null) return [];
  const scope = state.scopes[scopeId];
  if (scope === undefined) return [];
  return scope.operationIds
    .map((id) => state.operations[id])
    .filter((operation): operation is OperationState => operation !== undefined);
}

export function selectDiagnosticsForScope(
  state: FrontendState,
  scopeId: string | null,
): DiagnosticState[] {
  return state.diagnostics.filter(
    (diagnostic) => diagnostic.scopeId === scopeId || diagnostic.scopeId === null,
  );
}

export function selectScopeGroups(state: FrontendState): ScopeGroup[] {
  const groups = new Map<string, ScopeGroup>();
  for (const scope of selectScopes(state)) {
    const frontierSuffix = scope.frontierRound === null ? "" : `:${scope.frontierRound}`;
    const key = `${scope.group}${frontierSuffix}`;
    const label = scope.group === "frontier"
      ? `Frontier ${scope.frontierRound ?? ""}`.trim()
      : scope.group[0]!.toUpperCase() + scope.group.slice(1);
    const group = groups.get(key);
    if (group === undefined) groups.set(key, { key, label, scopes: [scope] });
    else group.scopes.push(scope);
  }
  return [...groups.values()];
}

export function candidateScopes(state: FrontendState, candidateId: string): ScopeState[] {
  return state.scopeOrder
    .map((id) => state.scopes[id])
    .filter((scope): scope is ScopeState => scope?.candidateId === candidateId);
}

/** Every candidate's scopes, from a single pass over `scopeOrder`.
 *
 * Callers that need this for ALL candidates (the sidebar, the Gantt chart,
 * the active-candidate count) used to call `candidateScopes` once per
 * candidate, each call rescanning every scope in the run — O(candidates x
 * scopes) work repeated on every rebuild. Frontier expansion pushes both of
 * those counts into the hundreds, so that product is what made the sidebar
 * progressively more expensive to redraw as a run went on. */
export function groupScopesByCandidate(state: FrontendState): Map<string, ScopeState[]> {
  const grouped = new Map<string, ScopeState[]>();
  for (const id of state.scopeOrder) {
    const scope = state.scopes[id];
    if (scope === undefined || scope.candidateId === null) continue;
    const scopes = grouped.get(scope.candidateId);
    if (scopes === undefined) grouped.set(scope.candidateId, [scope]);
    else scopes.push(scope);
  }
  return grouped;
}

export function currentCandidateScope(scopes: ScopeState[]): ScopeState | null {
  const rank = (scope: ScopeState): number => {
    if (scope.status === "running") return 4;
    if (scope.status === "failed") return 3;
    if (scope.status === "pending") return 2;
    return 1;
  };
  return [...scopes].sort(
    (left, right) => rank(right) - rank(left) || right.createdOrder - left.createdOrder,
  )[0] ?? null;
}

export const TERMINAL_CANDIDATE_STATUSES = new Set([
  "verified",
  "rejected",
  "insufficient",
  "agent_error",
]);

/** Shared by the sidebar row and the Gantt chart row for the same candidate,
 * so the two views can never disagree about what state a candidate is in. */
export function candidateDisplayStatus(candidate: CandidateState, current: ScopeState): string {
  if (TERMINAL_CANDIDATE_STATUSES.has(candidate.status)) return candidate.status;
  if (current.status === "running" || current.status === "failed") return current.status;
  if (candidate.status === "investigating") return "investigating";
  return "queued";
}

// `scope.elapsedSeconds` only arrives with that scope's own completion event,
// so a still-running scope needs its duration ticked client-side from its
// startedAt instead. Pulled out as a pure function (of the scope state and
// "now") so the actual time math is unit-testable directly, independent of
// the setInterval + createMemo wiring around it.
export function computeScopeDurationSeconds(scope: ScopeState, nowMs: number): number {
  if (scope.status === "running" && scope.startedAt) {
    const started = Date.parse(scope.startedAt);
    if (!Number.isNaN(started)) return Math.max(0, (nowMs - started) / 1000);
  }
  return scope.elapsedSeconds;
}

const GANTT_ROW_CAP = 60;

/** One row per system/report scope and one aggregate row per candidate
 * (spanning all of its rounds, same collapse the sidebar already does),
 * each with a start offset and duration relative to the run's own start —
 * the data a Gantt-style timeline needs to place and size its bars. */
export function buildGanttRows(state: FrontendState, nowMs: number): GanttRow[] {
  const runStartedAt = state.run.startedAt ? Date.parse(state.run.startedAt) : NaN;
  if (Number.isNaN(runStartedAt)) return [];

  const offsetOf = (iso: string | null): number | null => {
    if (!iso) return null;
    const parsed = Date.parse(iso);
    if (Number.isNaN(parsed)) return null;
    return Math.max(0, (parsed - runStartedAt) / 1000);
  };

  const rows: GanttRow[] = [];

  const systemScopes = state.scopeOrder
    .map((id) => state.scopes[id])
    .filter((scope): scope is ScopeState => scope !== undefined && scope.candidateId === null);
  for (const scope of systemScopes) {
    // Same exclusions as the sidebar: finalization's five near-instant
    // checks and the synthetic final-report wrapper have nothing worth
    // plotting on a timeline.
    if (scope.group === "finalization" || scope.id === "final-report") continue;
    const offset = offsetOf(scope.startedAt);
    if (offset === null) continue; // hasn't started yet — nothing to plot
    rows.push({
      id: `scope:${scope.id}`,
      label: scope.name,
      group: ["report", "finalization"].includes(scope.group) ? "report" : "system",
      status: scope.status,
      startOffsetSeconds: offset,
      durationSeconds: computeScopeDurationSeconds(scope, nowMs),
    });
  }

  const scopesByCandidate = groupScopesByCandidate(state);
  for (const candidateId of state.candidateOrder) {
    const candidate = state.candidates[candidateId];
    if (!candidate) continue;
    const scopes = scopesByCandidate.get(candidateId) ?? [];
    const current = currentCandidateScope(scopes);
    if (!current) continue;
    const startTimestamps = scopes
      .map((scope) => scope.startedAt)
      .filter((value): value is string => value !== null)
      .map((iso) => Date.parse(iso))
      .filter((value) => !Number.isNaN(value));
    if (startTimestamps.length === 0) continue; // queued, hasn't started yet
    const earliestStartMs = Math.min(...startTimestamps);
    let endMs = nowMs;
    if (TERMINAL_CANDIDATE_STATUSES.has(candidate.status)) {
      const completionTimestamps = scopes
        .map((scope) => scope.completedAt)
        .filter((value): value is string => value !== null)
        .map((iso) => Date.parse(iso))
        .filter((value) => !Number.isNaN(value));
      if (completionTimestamps.length > 0) endMs = Math.max(...completionTimestamps);
    }
    rows.push({
      id: `candidate:${candidateId}`,
      label: candidate.functionName,
      group: "candidates",
      status: candidateDisplayStatus(candidate, current),
      startOffsetSeconds: Math.max(0, (earliestStartMs - runStartedAt) / 1000),
      durationSeconds: Math.max(0, (endMs - earliestStartMs) / 1000),
    });
  }

  rows.sort((left, right) => left.startOffsetSeconds - right.startOffsetSeconds);
  return rows.length > GANTT_ROW_CAP ? rows.slice(-GANTT_ROW_CAP) : rows;
}
