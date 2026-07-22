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

export function selectArtifactsForScope(state: FrontendState, scopeId: string | null): string[] {
  return scopeId === null ? [] : [...(state.scopes[scopeId]?.artifactPaths ?? [])];
}

export function selectCandidates(state: FrontendState): CandidateState[] {
  return state.candidateOrder
    .map((id) => state.candidates[id])
    .filter((candidate): candidate is CandidateState => candidate !== undefined);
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

export function selectProgress(state: FrontendState): { completed: number; total: number } {
  return { completed: state.run.candidateCompleted, total: state.run.candidateTotal };
}

export function selectIsRunning(state: FrontendState): boolean {
  return state.run.status === "running";
}
