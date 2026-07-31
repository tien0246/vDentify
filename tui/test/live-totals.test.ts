import { describe, expect, test } from "bun:test";
import { unwrap } from "solid-js/store";

import {
  applyBackendUpdates,
  reduceEvent,
  type BackendUpdate,
} from "../src/reducer";
import {
  createFrontendStore,
  createInitialState,
  type FrontendState,
} from "../src/state";
import { PROTOCOL_SCHEMA_VERSION, type EventEnvelope } from "../src/protocol";

let sequence = 0;

function event(overrides: Partial<EventEnvelope> = {}): EventEnvelope {
  sequence += 1;
  return {
    schema_version: PROTOCOL_SCHEMA_VERSION,
    sequence,
    timestamp: `2026-07-21T00:00:${String(sequence % 60).padStart(2, "0")}Z`,
    run_id: "run-1",
    scope_id: "investigation",
    parent_scope_id: null,
    candidate_id: null,
    group: "initial",
    category: "lifecycle",
    name: "scope.created",
    status: "pending",
    message: "m",
    operation_id: null,
    data: {},
    ...overrides,
  };
}

/** A run with two candidates, interleaved LLM and tool calls (some still in
 * flight at the end), a failed call, and a mix of diagnostic levels. */
function representativeRun(): EventEnvelope[] {
  const events: EventEnvelope[] = [
    event({ name: "run.started", scope_id: "run", group: "system", status: "running" }),
  ];
  for (const candidateId of ["cand-a", "cand-b"]) {
    const scopeId = `${candidateId}:investigation`;
    events.push(event({
      name: "candidate.registered", candidate_id: candidateId, scope_id: "candidate-selection",
      data: { function_name: `func_${candidateId}`, state: "investigating" },
    }));
    events.push(event({
      name: "scope.started", scope_id: scopeId, candidate_id: candidateId, status: "running",
      data: { name: "Investigation", stage: "investigation" },
    }));
    for (let index = 0; index < 4; index += 1) {
      const operationId = `${scopeId}:op-${index}`;
      const kind = index % 2 === 0 ? "llm" : "tool";
      events.push(event({
        name: "operation.started", scope_id: scopeId, candidate_id: candidateId,
        operation_id: operationId, category: "operation", status: "running",
        data: { kind, name: `${kind}_${index}`, model: "test-model", base_url: "http://llm" },
      }));
      events.push(event({
        name: "operation.progress", scope_id: scopeId, candidate_id: candidateId,
        operation_id: operationId, category: "operation", status: "running",
        data: { input_tokens: 100 },
      }));
      // The last call of each candidate is deliberately left running.
      if (index === 3) continue;
      events.push(event({
        name: index === 2 ? "operation.failed" : "operation.completed",
        scope_id: scopeId, candidate_id: candidateId, operation_id: operationId,
        category: "operation", status: index === 2 ? "failed" : "completed",
        data: { input_tokens: 250, output_tokens: 40, cached_tokens: 10, elapsed_seconds: 1.5 },
      }));
    }
    events.push(event({
      name: "diagnostic.info", scope_id: scopeId, candidate_id: candidateId,
      category: "diagnostic", message: "thinking", data: { logger: "vdentify" },
    }));
    events.push(event({
      name: "diagnostic.warning", scope_id: scopeId, candidate_id: candidateId,
      category: "diagnostic", status: "warning", message: "slow tool",
    }));
    events.push(event({
      name: "diagnostic.error", scope_id: scopeId, candidate_id: candidateId,
      category: "diagnostic", status: "failed", message: "tool blew up",
    }));
  }
  return events;
}

/** What the removed `createMemo`s used to compute by scanning everything. */
function totalsByFullScan(state: FrontendState) {
  const operations = Object.values(state.operations);
  let inputTokens = 0;
  let outputTokens = 0;
  let cachedTokens = 0;
  let model: string | null = null;
  let baseUrl: string | null = null;
  for (const operation of operations) {
    const details = operation.details;
    if (typeof details.input_tokens === "number") inputTokens += details.input_tokens;
    if (typeof details.output_tokens === "number") outputTokens += details.output_tokens;
    if (typeof details.cached_tokens === "number") cachedTokens += details.cached_tokens;
    if (typeof details.model === "string" && details.model.length > 0) model = details.model;
    if (typeof details.base_url === "string" && details.base_url.length > 0) {
      baseUrl = details.base_url;
    }
  }
  return {
    llmCalls: operations.filter((operation) => operation.kind === "llm").length,
    toolCalls: operations.filter((operation) => operation.kind === "tool").length,
    inputTokens,
    outputTokens,
    cachedTokens,
    model,
    baseUrl,
    issueCount: state.diagnostics.filter((diagnostic) => diagnostic.level !== "info").length,
  };
}

describe("incrementally maintained live totals", () => {
  test("match a full scan of the operations and diagnostics they replaced", () => {
    const state = representativeRun().reduce(reduceEvent, createInitialState());
    // Guard the fixture itself: a run where nothing happened would pass the
    // comparison below trivially.
    expect(state.totals.llmCalls + state.totals.toolCalls).toBe(8);
    expect(state.totals.inputTokens).toBeGreaterThan(0);
    expect(state.totals.issueCount).toBe(4);
    expect(state.totals).toEqual(totalsByFullScan(state));
  });

  test("token totals count each operation once, not once per event it emits", () => {
    // started -> progress -> completed all carry input_tokens for the SAME
    // call; only the final value may be added to the run total.
    const operationId = "op-1";
    const state = [
      event({
        name: "operation.started", operation_id: operationId, category: "operation",
        status: "running", data: { kind: "llm", name: "llm", input_tokens: 10 },
      }),
      event({
        name: "operation.progress", operation_id: operationId, category: "operation",
        status: "running", data: { input_tokens: 60 },
      }),
      event({
        name: "operation.completed", operation_id: operationId, category: "operation",
        status: "completed", data: { input_tokens: 175, output_tokens: 25 },
      }),
    ].reduce(reduceEvent, createInitialState());

    expect(state.totals.inputTokens).toBe(175);
    expect(state.totals.outputTokens).toBe(25);
    expect(state.totals.llmCalls).toBe(1);
  });

  test("runningOperationIds tracks exactly the in-flight operations", () => {
    const state = representativeRun().reduce(reduceEvent, createInitialState());
    const runningByScan = Object.values(state.operations)
      .filter((operation) => operation.status === "running")
      .map((operation) => operation.id)
      .sort();

    expect(runningByScan).toHaveLength(2);
    expect([...state.runningOperationIds].sort()).toEqual(runningByScan);
  });
});

describe("batched backend updates", () => {
  test("one batched write lands the same state as one write per event", () => {
    const events = representativeRun();

    const perEvent = createFrontendStore();
    for (const item of events) applyBackendUpdates(perEvent, [{ kind: "event", event: item }]);

    const batched = createFrontendStore();
    applyBackendUpdates(batched, events.map((item) => ({ kind: "event" as const, event: item })));

    expect(unwrap(batched.state)).toEqual(unwrap(perEvent.state));
  });

  test("interleaved stderr lines keep their arrival order within a batch", () => {
    const store = createFrontendStore();
    const updates: BackendUpdate[] = [
      { kind: "stderr", line: "first" },
      { kind: "event", event: event({ name: "diagnostic.info", message: "middle" }) },
      { kind: "stderr", line: "[ERROR] last" },
    ];
    applyBackendUpdates(store, updates);

    expect(store.state.diagnostics.map((diagnostic) => diagnostic.message)).toEqual([
      "first",
      "middle",
      "[ERROR] last",
    ]);
    // Only the stderr ERROR line counts as an issue; the other two are info.
    expect(store.state.totals.issueCount).toBe(1);
  });

  test("an empty batch leaves the store untouched", () => {
    const store = createFrontendStore();
    const before = unwrap(store.state);
    applyBackendUpdates(store, []);
    expect(unwrap(store.state)).toBe(before);
  });
});
