import { describe, expect, test } from "bun:test";

import { buildGanttRows, computeScopeDurationSeconds } from "../src/selectors";
import {
  createInitialState,
  type CandidateState,
  type FrontendState,
  type ScopeState,
} from "../src/state";

const RUN_START = "2026-07-21T00:00:00.000Z";
const RUN_START_MS = Date.parse(RUN_START);

function scope(overrides: Partial<ScopeState> = {}): ScopeState {
  return {
    id: "scope-1",
    parentId: null,
    candidateId: null,
    group: "system",
    name: "Scope 1",
    stage: null,
    round: null,
    frontierRound: null,
    status: "pending",
    createdOrder: 0,
    startedAt: null,
    completedAt: null,
    elapsedSeconds: 0,
    operationIds: [],
    artifactPaths: [],
    artifactTypes: {},
    errorCount: 0,
    warningCount: 0,
    ...overrides,
  };
}

function candidate(overrides: Partial<CandidateState> = {}): CandidateState {
  return {
    id: "cand-1",
    functionName: "parse_header",
    beforeAddress: "0x1000",
    afterAddress: "0x1000",
    similarity: null,
    confidence: null,
    origin: "initial",
    order: 0,
    frontierRound: null,
    status: "investigating",
    ...overrides,
  };
}

/** A run-started state with the given scopes/candidates registered in order. */
function stateWith(
  scopes: ScopeState[],
  candidates: CandidateState[] = [],
  runStartedAt: string | null = RUN_START,
): FrontendState {
  const state = createInitialState();
  state.run.status = "running";
  state.run.startedAt = runStartedAt;
  for (const item of scopes) {
    state.scopes[item.id] = item;
    state.scopeOrder.push(item.id);
  }
  for (const item of candidates) {
    state.candidates[item.id] = item;
    state.candidateOrder.push(item.id);
  }
  return state;
}

describe("computeScopeDurationSeconds", () => {
  test("ticks a running scope forward from its own startedAt", () => {
    const running = scope({ status: "running", startedAt: RUN_START, elapsedSeconds: 0 });
    expect(computeScopeDurationSeconds(running, RUN_START_MS + 4_500)).toBe(4.5);
  });

  test("never returns a negative duration when now precedes startedAt", () => {
    const running = scope({ status: "running", startedAt: RUN_START });
    expect(computeScopeDurationSeconds(running, RUN_START_MS - 10_000)).toBe(0);
  });

  test("uses the backend-reported elapsedSeconds for a completed scope", () => {
    const completed = scope({
      status: "completed",
      startedAt: RUN_START,
      completedAt: "2026-07-21T00:00:03.000Z",
      elapsedSeconds: 3,
    });
    // `nowMs` is far in the future, so a live-ticked value would be ~1000s.
    expect(computeScopeDurationSeconds(completed, RUN_START_MS + 1_000_000)).toBe(3);
  });

  test("falls back to elapsedSeconds when a running scope has no startedAt", () => {
    const running = scope({ status: "running", startedAt: null, elapsedSeconds: 7 });
    expect(computeScopeDurationSeconds(running, RUN_START_MS + 5_000)).toBe(7);
  });

  test("falls back to elapsedSeconds when startedAt is unparseable", () => {
    const running = scope({ status: "running", startedAt: "not-a-date", elapsedSeconds: 2 });
    expect(computeScopeDurationSeconds(running, RUN_START_MS + 5_000)).toBe(2);
  });
});

describe("buildGanttRows", () => {
  test("returns no rows when the run has not started", () => {
    const state = stateWith([scope({ status: "running", startedAt: RUN_START })], [], null);
    expect(buildGanttRows(state, RUN_START_MS + 1_000)).toEqual([]);
  });

  test("places system scope rows at their offset from the run start", () => {
    const state = stateWith([
      scope({
        id: "preprocessing",
        group: "preprocessing",
        name: "Preprocessing",
        status: "completed",
        startedAt: RUN_START,
        completedAt: "2026-07-21T00:00:02.000Z",
        elapsedSeconds: 2,
      }),
      scope({
        id: "mcp-startup",
        group: "system",
        name: "MCP startup",
        status: "running",
        createdOrder: 1,
        startedAt: "2026-07-21T00:00:05.000Z",
      }),
    ]);
    const rows = buildGanttRows(state, RUN_START_MS + 8_000);
    expect(rows.map((row) => row.id)).toEqual(["scope:preprocessing", "scope:mcp-startup"]);
    expect(rows[0]).toMatchObject({
      label: "Preprocessing",
      group: "system",
      status: "completed",
      startOffsetSeconds: 0,
      durationSeconds: 2,
    });
    // Still running, so its duration is measured against nowMs.
    expect(rows[1]).toMatchObject({
      group: "system",
      status: "running",
      startOffsetSeconds: 5,
      durationSeconds: 3,
    });
  });

  test("maps report-group scopes to the report lane", () => {
    const state = stateWith([
      scope({
        id: "report-writing",
        group: "report",
        name: "Report",
        status: "running",
        startedAt: "2026-07-21T00:00:01.000Z",
      }),
    ]);
    expect(buildGanttRows(state, RUN_START_MS + 3_000)[0]?.group).toBe("report");
  });

  test("skips finalization scopes, the final-report wrapper and unstarted scopes", () => {
    const state = stateWith([
      scope({
        id: "coverage-check",
        group: "finalization",
        status: "completed",
        startedAt: RUN_START,
        elapsedSeconds: 1,
      }),
      scope({
        id: "final-report",
        group: "report",
        status: "completed",
        startedAt: RUN_START,
        elapsedSeconds: 1,
      }),
      scope({ id: "not-started", group: "system", status: "pending", startedAt: null }),
    ]);
    expect(buildGanttRows(state, RUN_START_MS + 5_000)).toEqual([]);
  });

  test("skips scope ids in scopeOrder that have no scope entry", () => {
    const state = stateWith([
      scope({
        id: "preprocessing",
        group: "preprocessing",
        status: "completed",
        startedAt: RUN_START,
        elapsedSeconds: 1,
      }),
    ]);
    state.scopeOrder.push("ghost-scope");
    const rows = buildGanttRows(state, RUN_START_MS + 5_000);
    expect(rows.map((row) => row.id)).toEqual(["scope:preprocessing"]);
  });

  test("skips candidate ids in candidateOrder that have no candidate entry", () => {
    const state = stateWith([], []);
    state.candidateOrder.push("ghost-candidate");
    expect(buildGanttRows(state, RUN_START_MS + 5_000)).toEqual([]);
  });

  test("aggregates a running candidate's rounds into one row ticked against nowMs", () => {
    const state = stateWith(
      [
        scope({
          id: "cand-1:r1",
          candidateId: "cand-1",
          group: "initial",
          status: "completed",
          startedAt: "2026-07-21T00:00:02.000Z",
          completedAt: "2026-07-21T00:00:04.000Z",
          elapsedSeconds: 2,
        }),
        scope({
          id: "cand-1:r2",
          candidateId: "cand-1",
          group: "initial",
          status: "running",
          createdOrder: 1,
          startedAt: "2026-07-21T00:00:04.000Z",
        }),
      ],
      [candidate({ status: "investigating" })],
    );
    const rows = buildGanttRows(state, RUN_START_MS + 10_000);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      id: "candidate:cand-1",
      label: "parse_header",
      group: "candidates",
      status: "running",
      startOffsetSeconds: 2,
      durationSeconds: 8, // nowMs - earliest start, because it is still running
    });
  });

  test("ends a terminal candidate's row at its latest scope completion", () => {
    const state = stateWith(
      [
        scope({
          id: "cand-1:r1",
          candidateId: "cand-1",
          group: "initial",
          status: "completed",
          startedAt: "2026-07-21T00:00:02.000Z",
          completedAt: "2026-07-21T00:00:06.000Z",
          elapsedSeconds: 4,
        }),
      ],
      [candidate({ status: "verified" })],
    );
    const rows = buildGanttRows(state, RUN_START_MS + 60_000);
    expect(rows[0]).toMatchObject({
      status: "verified",
      startOffsetSeconds: 2,
      durationSeconds: 4,
    });
  });

  test("skips a candidate whose scopes have not started yet", () => {
    const state = stateWith(
      [
        scope({
          id: "cand-1:r1",
          candidateId: "cand-1",
          group: "initial",
          status: "pending",
          startedAt: null,
        }),
      ],
      [candidate({ status: "queued" })],
    );
    expect(buildGanttRows(state, RUN_START_MS + 5_000)).toEqual([]);
  });

  test("orders rows by start offset and caps the row count at 60", () => {
    const scopes: ScopeState[] = [];
    // Registered newest-first so the output proves it is sorted, not just
    // echoing scopeOrder.
    for (let index = 70; index >= 1; index -= 1) {
      scopes.push(
        scope({
          id: `scope-${index}`,
          group: "system",
          name: `Scope ${index}`,
          status: "completed",
          createdOrder: 70 - index,
          startedAt: new Date(RUN_START_MS + index * 1_000).toISOString(),
          elapsedSeconds: 1,
        }),
      );
    }
    const rows = buildGanttRows(stateWith(scopes), RUN_START_MS + 200_000);
    expect(rows).toHaveLength(60);
    const offsets = rows.map((row) => row.startOffsetSeconds);
    expect(offsets).toEqual([...offsets].sort((left, right) => left - right));
    // Cap keeps the most recent rows, so the earliest 10 are dropped.
    expect(offsets[0]).toBe(11);
    expect(offsets.at(-1)).toBe(70);
  });
});
