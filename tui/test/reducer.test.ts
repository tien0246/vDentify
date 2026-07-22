import { describe, expect, test } from "bun:test";

import { appendStderrLine, reduceEvent } from "../src/reducer";
import {
  selectDiagnosticsForScope,
  selectOperationsForScope,
  selectScopeGroups,
  selectScopes,
} from "../src/selectors";
import { createInitialState, type FrontendState } from "../src/state";
import { PROTOCOL_SCHEMA_VERSION, type EventEnvelope } from "../src/protocol";

function event(overrides: Partial<EventEnvelope> = {}): EventEnvelope {
  return {
    schema_version: PROTOCOL_SCHEMA_VERSION,
    sequence: 1,
    timestamp: "2026-07-21T00:00:00Z",
    run_id: "run-1",
    scope_id: "preprocessing",
    parent_scope_id: null,
    candidate_id: null,
    group: "preprocessing",
    category: "lifecycle",
    name: "scope.created",
    status: "pending",
    message: "Preprocessing",
    operation_id: null,
    data: { name: "Preprocessing" },
    ...overrides,
  };
}

function apply(state: FrontendState, ...events: EventEnvelope[]): FrontendState {
  return events.reduce(reduceEvent, state);
}

describe("frontend reducer", () => {
  test("creates a scope and transitions it without changing order or selection", () => {
    const initial = createInitialState();
    initial.view.selectedScopeId = "keep-selected";
    const state = apply(
      initial,
      event(),
      event({ sequence: 2, name: "scope.started", status: "running" }),
      event({
        sequence: 3,
        name: "scope.completed",
        status: "completed",
        data: { elapsed_seconds: 4.5 },
      }),
    );
    expect(state.scopeOrder).toEqual(["preprocessing"]);
    expect(state.scopes.preprocessing?.createdOrder).toBe(0);
    expect(state.scopes.preprocessing?.status).toBe("completed");
    expect(state.scopes.preprocessing?.startedAt).not.toBeNull();
    expect(state.scopes.preprocessing?.elapsedSeconds).toBe(4.5);
    expect(state.view.selectedScopeId).toBe("keep-selected");
  });

  test("registers initial and frontier candidates in deterministic arrival order", () => {
    const state = apply(
      createInitialState(),
      event({
        name: "candidate.registered",
        candidate_id: "a",
        group: "initial",
        data: { candidate_id: "a", function_name: "alpha", origin: "initial", order: 0 },
      }),
      event({
        sequence: 2,
        name: "candidate.registered",
        scope_id: "frontier:2:discovery",
        candidate_id: "b",
        group: "frontier",
        data: {
          candidate_id: "b",
          function_name: "beta",
          origin: "frontier",
          order: 1,
          frontier_round: 2,
        },
      }),
    );
    expect(state.candidateOrder).toEqual(["a", "b"]);
    expect(state.candidates.a?.origin).toBe("initial");
    expect(state.candidates.b?.frontierRound).toBe(2);
    expect(state.run).toMatchObject({ candidateTotal: 2, frontierRound: 2 });
  });

  test("counts terminal candidate state transitions once", () => {
    const state = apply(
      createInitialState(),
      event({
        name: "candidate.registered",
        candidate_id: "a",
        group: "initial",
        data: { candidate_id: "a", function_name: "alpha", origin: "initial", order: 0 },
      }),
      event({
        sequence: 2,
        name: "candidate.state",
        candidate_id: "a",
        group: "initial",
        status: "completed",
        data: { old_state: "investigating", new_state: "verified" },
      }),
      event({
        sequence: 3,
        name: "candidate.state",
        candidate_id: "a",
        group: "initial",
        status: "completed",
        data: { old_state: "investigating", new_state: "verified" },
      }),
    );
    expect(state.candidates.a?.status).toBe("verified");
    expect(state.run.candidateCompleted).toBe(1);
  });

  test("groups frontier scopes by round", () => {
    const state = apply(
      createInitialState(),
      event({ scope_id: "candidate:a:investigation:r1", group: "initial" }),
      event({
        sequence: 2,
        scope_id: "frontier:1:candidate:b:investigation:r1",
        group: "frontier",
        data: { name: "B", frontier_round: 1 },
      }),
      event({
        sequence: 3,
        scope_id: "frontier:2:candidate:c:investigation:r1",
        group: "frontier",
        data: { name: "C", frontier_round: 2 },
      }),
    );
    expect(selectScopeGroups(state).map((group) => group.key)).toEqual([
      "initial",
      "frontier:1",
      "frontier:2",
    ]);
  });

  test("tracks concurrent operations and pairs completion by ID", () => {
    const state = apply(
      createInitialState(),
      event(),
      event({
        sequence: 2,
        name: "operation.started",
        category: "operation",
        status: "running",
        operation_id: "op-a",
        data: { kind: "tool", tool_name: "query" },
      }),
      event({
        sequence: 3,
        name: "operation.started",
        category: "operation",
        status: "running",
        operation_id: "op-b",
        data: { kind: "llm", agent_role: "analyst" },
      }),
      event({
        sequence: 4,
        name: "operation.completed",
        category: "operation",
        status: "completed",
        operation_id: "op-a",
        data: { elapsed_seconds: 1.25 },
      }),
    );
    expect(selectOperationsForScope(state, "preprocessing").map((item) => item.id)).toEqual([
      "op-a",
      "op-b",
    ]);
    expect(state.operations["op-a"]?.status).toBe("completed");
    expect(state.operations["op-a"]?.elapsedSeconds).toBe(1.25);
    expect(state.operations["op-b"]?.status).toBe("running");
  });

  test("operation.progress merges a live stream preview without ending the operation", () => {
    const state = apply(
      createInitialState(),
      event(),
      event({
        sequence: 2,
        name: "operation.started",
        category: "operation",
        status: "running",
        operation_id: "op-a",
        data: { kind: "llm", agent_role: "analyst" },
      }),
      event({
        sequence: 3,
        name: "operation.progress",
        category: "operation",
        status: "running",
        operation_id: "op-a",
        message: "Streaming response",
        data: { kind: "llm", stream_preview: "The bounds check" },
      }),
      event({
        sequence: 4,
        name: "operation.progress",
        category: "operation",
        status: "running",
        operation_id: "op-a",
        message: "Streaming response",
        data: { kind: "llm", stream_preview: "The bounds check guards the write" },
      }),
    );
    const operation = state.operations["op-a"];
    expect(operation?.status).toBe("running");
    expect(operation?.details.stream_preview).toBe("The bounds check guards the write");
    expect(operation?.details.agent_role).toBe("analyst");
  });

  test("operation.progress for an unknown operation id is silently ignored", () => {
    const state = apply(
      createInitialState(),
      event(),
      event({
        sequence: 2,
        name: "operation.progress",
        category: "operation",
        status: "running",
        operation_id: "never-started",
        data: { kind: "llm", stream_preview: "..." },
      }),
    );
    expect(state.operations["never-started"]).toBeUndefined();
  });

  test("registers artifacts and diagnostics", () => {
    const state = apply(
      createInitialState(),
      event(),
      event({
        sequence: 2,
        name: "artifact.ready",
        category: "artifact",
        status: "completed",
        data: { path: "tui-result.json" },
      }),
      event({
        sequence: 3,
        name: "diagnostic.warning",
        category: "diagnostic",
        status: "warning",
        message: "limited evidence",
      }),
      event({
        sequence: 4,
        name: "diagnostic.error",
        category: "diagnostic",
        status: "failed",
        message: "analysis failed",
      }),
    );
    expect(state.scopes.preprocessing?.artifactPaths).toEqual(["tui-result.json"]);
    expect(state.run.resultPath).toBe("tui-result.json");
    expect(state.scopes.preprocessing).toMatchObject({ warningCount: 1, errorCount: 1 });
    expect(selectDiagnosticsForScope(state, "preprocessing").map((item) => item.message)).toEqual([
      "limited evidence",
      "analysis failed",
    ]);
  });

  test("keeps stable scope ordering after status changes and supports filtering", () => {
    let state = apply(
      createInitialState(),
      event({ scope_id: "one", data: { name: "First" } }),
      event({ sequence: 2, scope_id: "two", data: { name: "Second" } }),
      event({ sequence: 3, scope_id: "one", name: "scope.completed", status: "completed" }),
    );
    expect(state.scopeOrder).toEqual(["one", "two"]);
    state = { ...state, view: { ...state.view, filter: "second" } };
    expect(selectScopes(state).map((scope) => scope.id)).toEqual(["two"]);
  });

  test("classifies ordinary backend logs as info instead of errors", () => {
    let state = appendStderrLine(createInitialState(), "2026-07-22 [INFO] preprocessing");
    state = appendStderrLine(state, "2026-07-22 [WARNING] partial evidence");
    state = appendStderrLine(state, "2026-07-22 [ERROR] backend failed");
    expect(state.diagnostics.map((diagnostic) => diagnostic.level)).toEqual([
      "info",
      "warning",
      "error",
    ]);
  });
});
