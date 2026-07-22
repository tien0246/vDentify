import { afterEach, describe, expect, test } from "bun:test"
import { testRender } from "@opentui/solid"

import {
  Dashboard,
  buildWorkflowItems,
  computeLiveElapsedSeconds,
  filterResultArtifactPaths,
  layoutMode,
  shouldShowJumpButton,
} from "../src/app"
import { PROTOCOL_SCHEMA_VERSION, type EventEnvelope } from "../src/protocol"
import { reduceEvent } from "../src/reducer"
import { createFrontendStore, createInitialState, type FrontendState } from "../src/state"

let destroy: (() => void) | undefined

afterEach(() => {
  destroy?.()
  destroy = undefined
})

function populatedStore() {
  const state = createInitialState()
  state.run.status = "running"
  state.run.currentPhase = "Candidate analysis"
  state.run.candidateTotal = 2
  state.run.candidateCompleted = 1
  state.view.selectedScopeId = "candidate:a"
  state.scopeOrder = ["preprocess", "candidate:a"]
  state.scopes.preprocess = {
    id: "preprocess",
    parentId: null,
    candidateId: null,
    group: "preprocessing",
    name: "Binary extraction",
    stage: "extract",
    round: null,
    frontierRound: null,
    status: "completed",
    createdOrder: 0,
    startedAt: null,
    completedAt: null,
    elapsedSeconds: 2,
    operationIds: [],
    artifactPaths: [],
    artifactTypes: {},
    errorCount: 0,
    warningCount: 0,
  }
  state.scopes["candidate:a"] = {
    ...state.scopes.preprocess,
    id: "candidate:a",
    candidateId: "a",
    group: "initial",
    name: "Candidate one",
    status: "running",
    createdOrder: 1,
  }
  state.candidates.a = {
    id: "a",
    functionName: "candidate_function",
    beforeAddress: "0x1000",
    afterAddress: "0x1100",
    similarity: 0.9,
    confidence: 0.8,
    origin: "initial",
    order: 0,
    frontierRound: null,
    status: "investigating",
  }
  state.candidateOrder = ["a"]
  return createFrontendStore(state)
}

async function renderDashboard(width: number, height: number) {
  const store = populatedStore()
  const setup = await testRender(
    () => <Dashboard state={store.state} setState={store.setState} stopBackend={() => undefined} />,
    { width, height },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  return { frame: setup.captureCharFrame(), store, setup }
}

function scopeEvent(overrides: Partial<EventEnvelope> = {}): EventEnvelope {
  return {
    schema_version: PROTOCOL_SCHEMA_VERSION,
    sequence: 1,
    timestamp: "2026-07-21T00:00:00Z",
    run_id: "run-1",
    scope_id: "scope",
    parent_scope_id: null,
    candidate_id: null,
    group: "report",
    category: "lifecycle",
    name: "scope.created",
    status: "pending",
    message: "",
    operation_id: null,
    data: {},
    ...overrides,
  }
}

function runScopeLifecycle(
  state: FrontendState,
  seq: { next: number },
  scopeId: string,
  group: EventEnvelope["group"],
  message: string,
): FrontendState {
  let next = state
  next = reduceEvent(
    next,
    scopeEvent({
      sequence: seq.next++,
      scope_id: scopeId,
      group,
      name: "scope.created",
      status: "pending",
      message,
      data: { name: message },
    }),
  )
  next = reduceEvent(
    next,
    scopeEvent({ sequence: seq.next++, scope_id: scopeId, group, name: "scope.started", status: "running" }),
  )
  next = reduceEvent(
    next,
    scopeEvent({
      sequence: seq.next++,
      scope_id: scopeId,
      group,
      name: "scope.completed",
      status: "completed",
      data: { elapsed_seconds: 0.05 },
    }),
  )
  return next
}

describe("buildWorkflowItems via the real event stream", () => {
  test("omits finalization checks and the synthetic final-report wrapper through actual scope.created/started/completed events, not just a hand-built end state", () => {
    // Regression test for a real report: an earlier version merged the five
    // finalization scopes into one "Finalization checks" row and kept a
    // separate "Final Report" wrapper row, so the REPORT section showed 4
    // rows once the run finished (vs. 2 while it was still running) — the
    // finalization checks have nothing to drill into, and "final-report" is
    // a synthetic TUI-only scope that exists purely to carry the
    // final_report artifact.ready event, so the sidebar should always show
    // just the two real report steps regardless of how many events arrive.
    let state = createInitialState()
    const seq = { next: 1 }
    state = runScopeLifecycle(state, seq, "report:correlation", "report", "Preparing finding correlation")
    state = runScopeLifecycle(state, seq, "report:writer", "report", "Writing final report")
    state = runScopeLifecycle(state, seq, "finalization:reconcile", "finalization", "Reconciling standalone findings")
    state = runScopeLifecycle(state, seq, "finalization:report-provenance", "finalization", "Validating report provenance")
    state = runScopeLifecycle(state, seq, "finalization:cvss", "finalization", "Recomputing deterministic CVSS scores")
    state = runScopeLifecycle(state, seq, "finalization:tool-provenance", "finalization", "Enforcing tool provenance")
    state = runScopeLifecycle(state, seq, "finalization:quality", "finalization", "Scoring report quality")
    state = reduceEvent(
      state,
      scopeEvent({
        sequence: seq.next++,
        scope_id: "final-report",
        group: "report",
        name: "scope.created",
        status: "pending",
        message: "Final Report",
        data: { name: "Final Report" },
      }),
    )
    state = reduceEvent(
      state,
      scopeEvent({
        sequence: seq.next++,
        scope_id: "final-report",
        group: "report",
        category: "artifact",
        name: "artifact.ready",
        status: "completed",
        data: { artifact_type: "final_report", path: "tui-result.json" },
      }),
    )
    state = reduceEvent(
      state,
      scopeEvent({
        sequence: seq.next++,
        scope_id: "final-report",
        group: "report",
        name: "scope.completed",
        status: "completed",
      }),
    )

    const items = buildWorkflowItems(state)
    const reportRows = items.filter((item) => item.group === "report")
    expect(reportRows.map((item) => item.name)).toEqual([
      "Preparing finding correlation",
      "Writing final report",
    ])
    // Regression test: an earlier version excluded the "final-report" scope's
    // row entirely, which made it unselectable — since the backend only ever
    // attaches the final_report artifact (tui-result.json) to that exact
    // scope (see structured_backend.py), that silently made the completed
    // run's Result tab permanently empty. The "Writing final report" row
    // must resolve to whichever scope actually carries the artifact.
    const writerRow = reportRows.find((item) => item.name === "Writing final report")
    expect(writerRow?.scopeId).toBe("final-report")
    expect(state.scopes[writerRow!.scopeId]?.artifactPaths).toContain("tui-result.json")
  })
})

describe("computeLiveElapsedSeconds", () => {
  const baseRun = createInitialState().run

  test("computes elapsed from startedAt to now while the run is in progress", () => {
    const startedAt = "2026-01-01T00:00:00.000Z"
    const now = Date.parse(startedAt) + 5_000
    const run = { ...baseRun, status: "running" as const, startedAt, elapsedSeconds: 0 }
    expect(computeLiveElapsedSeconds(run, now)).toBe(5)
  })

  test("falls back to the backend's own elapsedSeconds once the run has finished", () => {
    const run = {
      ...baseRun,
      status: "completed" as const,
      startedAt: "2026-01-01T00:00:00.000Z",
      elapsedSeconds: 42.3,
    }
    // "now" is far past startedAt, but a finished run must report the
    // backend's own final duration, not keep counting up client-side.
    expect(computeLiveElapsedSeconds(run, Date.parse(run.startedAt!) + 999_000)).toBe(42.3)
  })

  test("falls back to elapsedSeconds when running but startedAt hasn't arrived yet", () => {
    const run = { ...baseRun, status: "running" as const, startedAt: null, elapsedSeconds: 0 }
    expect(computeLiveElapsedSeconds(run, Date.now())).toBe(0)
  })

  test("never returns a negative duration if startedAt is somehow in the future", () => {
    const startedAt = "2026-01-01T00:00:10.000Z"
    const now = Date.parse(startedAt) - 5_000
    const run = { ...baseRun, status: "running" as const, startedAt, elapsedSeconds: 0 }
    expect(computeLiveElapsedSeconds(run, now)).toBe(0)
  })
})

describe("shouldShowJumpButton", () => {
  const allAtBottom = { logs: true, stream: true, output: true, errors: true, summary: true }

  test("hides on Summary — there's no jump target, it's live stats, not a scroll", () => {
    expect(shouldShowJumpButton("summary", true, { ...allAtBottom, summary: false })).toBe(false)
  })

  test("hides whenever the detail pane itself isn't shown (narrow mode, list screen)", () => {
    expect(shouldShowJumpButton("logs", false, { ...allAtBottom, logs: false })).toBe(false)
  })

  test("hides for a tab once its own view reports it's already at the bottom", () => {
    expect(shouldShowJumpButton("errors", true, allAtBottom)).toBe(false)
  })

  test("shows for a tab once its own view reports it is NOT at the bottom", () => {
    expect(shouldShowJumpButton("errors", true, { ...allAtBottom, errors: false })).toBe(true)
  })

  test("each tab's visibility depends only on its own atBottom entry, not the others'", () => {
    // Regression test: an earlier version showed the button on every
    // non-Activity tab unconditionally, so clicking it there never hid it
    // no matter how many times the user jumped to the bottom. Two tabs in
    // opposite atBottom states must disagree on visibility.
    const mixed = { ...allAtBottom, stream: false, output: true }
    expect(shouldShowJumpButton("stream", true, mixed)).toBe(true)
    expect(shouldShowJumpButton("output", true, mixed)).toBe(false)
  })
})

describe("filterResultArtifactPaths", () => {
  test("excludes evidence_bundle artifacts, which have no formatted panel and only ever show as raw JSON", () => {
    const store = populatedStore()
    store.setState("scopes", "candidate:a", "artifactPaths", [
      "evidence-bundle.json",
      "investigation-state.json",
      "tui-result.json",
    ])
    store.setState("scopes", "candidate:a", "artifactTypes", {
      "evidence-bundle.json": "evidence_bundle",
      "investigation-state.json": "candidate_investigation",
      "tui-result.json": "final_report",
    })
    const scope = store.state.scopes["candidate:a"]!
    const result = filterResultArtifactPaths(scope.artifactPaths, [scope])
    expect(result.sort()).toEqual(["investigation-state.json", "tui-result.json"])
  })

  test("keeps untyped artifacts (no artifact_type tag) rather than dropping them", () => {
    const store = populatedStore()
    store.setState("scopes", "candidate:a", "artifactPaths", ["unknown.json"])
    const scope = store.state.scopes["candidate:a"]!
    expect(filterResultArtifactPaths(scope.artifactPaths, [scope])).toEqual(["unknown.json"])
  })
})

describe("responsive dashboard", () => {
  test("collapses every candidate round into one workflow row", () => {
    const store = populatedStore()
    store.setState("scopes", "candidate:a:classification:r2", {
      ...store.state.scopes["candidate:a"]!,
      id: "candidate:a:classification:r2",
      name: "Classification R2",
      stage: "classification",
      round: 2,
      status: "pending",
      createdOrder: 2,
    })
    store.setState("scopeOrder", ["preprocess", "candidate:a", "candidate:a:classification:r2"])
    const rows = buildWorkflowItems(store.state).filter((item) => item.candidateId === "a")
    expect(rows).toHaveLength(1)
    expect(rows[0]?.name).toBe("candidate_function")
    expect(rows[0]?.workflow).toContain("Investigate")
    expect(rows[0]?.workflow).toContain("Classify")
  })

  test("omits finalization checks but merges final-report into the Writing final report row", () => {
    // Regression test: five deterministic finalization checks (reconcile,
    // validate provenance, recompute CVSS, enforce tool provenance, score
    // quality) never have any tool/LLM operations attached to their scopes,
    // so they add nothing worth a row. "final-report" is different — it's a
    // synthetic TUI-only scope, but it's also the ONLY scope the backend
    // ever attaches the final_report artifact to, so it can't be omitted
    // outright (that made the Result tab's content unreachable once a run
    // finished). It gets merged into the "Writing final report" row instead:
    // one row, still named for report-writing, but backed by whichever
    // scope actually carries the artifact once it exists.
    const store = populatedStore()
    const finalizationScope = (id: string, name: string, elapsedSeconds: number) => ({
      ...store.state.scopes.preprocess!,
      id,
      group: "finalization" as const,
      name,
      status: "completed" as const,
      elapsedSeconds,
    })
    store.setState("scopes", "report:writer", {
      ...store.state.scopes.preprocess!,
      id: "report:writer",
      group: "report",
      name: "Writing final report",
      status: "completed",
      elapsedSeconds: 70.5,
    })
    store.setState("scopes", "finalization:reconcile", finalizationScope("finalization:reconcile", "Reconciling standalone findings", 0.1))
    store.setState("scopes", "finalization:report-provenance", finalizationScope("finalization:report-provenance", "Validating report provenance", 0))
    store.setState("scopes", "finalization:cvss", finalizationScope("finalization:cvss", "Recomputing deterministic CVSS scores", 0))
    store.setState("scopes", "finalization:tool-provenance", finalizationScope("finalization:tool-provenance", "Enforcing tool provenance", 0))
    store.setState("scopes", "finalization:quality", finalizationScope("finalization:quality", "Scoring report quality", 0.2))
    store.setState("scopes", "final-report", {
      ...store.state.scopes.preprocess!,
      id: "final-report",
      group: "report",
      name: "Final Report",
      status: "completed",
      elapsedSeconds: 0,
      artifactPaths: ["tui-result.json"],
      artifactTypes: { "tui-result.json": "final_report" },
    })
    store.setState("scopeOrder", [
      "preprocess",
      "candidate:a",
      "report:writer",
      "finalization:reconcile",
      "finalization:report-provenance",
      "finalization:cvss",
      "finalization:tool-provenance",
      "finalization:quality",
      "final-report",
    ])
    const items = buildWorkflowItems(store.state)
    const reportRows = items.filter((item) => item.group === "report")
    expect(reportRows).toHaveLength(1)
    expect(reportRows[0]?.name).toBe("Writing final report")
    expect(reportRows[0]?.scopeId).toBe("final-report")
    expect(store.state.scopes[reportRows[0]!.scopeId]?.artifactPaths).toContain("tui-result.json")
  })

  test("a frontier discovery scope gets a clear 'FR' prefix, not a bare X that reads as a failure mark", () => {
    const store = populatedStore()
    store.setState("scopes", "frontier:1:discovery", {
      ...store.state.scopes.preprocess!,
      id: "frontier:1:discovery",
      group: "frontier",
      name: "Discovering frontier round 1",
      status: "completed",
      createdOrder: 2,
    })
    store.setState("scopeOrder", ["preprocess", "candidate:a", "frontier:1:discovery"])
    const row = buildWorkflowItems(store.state).find((item) => item.scopeId === "frontier:1:discovery")
    expect(row?.prefix).toBe("✓FR")
    expect(row?.prefix).not.toMatch(/X$/)
  })

  test.each([
    [160, 45, "wide"],
    [110, 30, "compact"],
    [90, 25, "compact"],
    [70, 22, "narrow"],
    [50, 16, "narrow"],
  ] as const)("classifies %ix%i as %s", async (width, height, expected) => {
    expect(layoutMode(width)).toBe(expected)
    const { frame } = await renderDashboard(width, height)
    expect(frame).toContain("candidate_function")
    if (width >= 80) expect(frame).toContain("Activity")
    if (height < 20) expect(frame).not.toContain("Waiting for backend events")
  })

  test("bridged log entries stay scoped per workflow instead of merging into one blob", async () => {
    const store = populatedStore()
    store.setState("scopes", "mcp-preflight", {
      ...store.state.scopes.preprocess!,
      id: "mcp-preflight",
      name: "MCP preflight",
      createdOrder: 2,
    })
    store.setState("scopeOrder", [...store.state.scopeOrder, "mcp-preflight"])
    store.setState("diagnostics", [
      {
        id: "protocol:1",
        scopeId: "preprocess",
        level: "info",
        message: "unpacking the vulnerable binary",
        timestamp: "2026-07-21T09:10:00.000Z",
        details: { logger: "patchpoc.preprocessing" },
        source: "protocol",
      },
      {
        id: "protocol:2",
        scopeId: "mcp-preflight",
        level: "info",
        message: "codeql server responded to ping",
        timestamp: "2026-07-21T09:10:01.000Z",
        details: { logger: "patchpoc.tools.mcp" },
        source: "protocol",
      },
    ])

    store.setState("view", "selectedScopeId", "preprocess")
    const preprocessRender = await testRender(
      () => <Dashboard state={store.state} setState={store.setState} stopBackend={() => undefined} />,
      { width: 160, height: 40 },
    )
    await preprocessRender.renderOnce()
    const preprocessFrame = preprocessRender.captureCharFrame()
    expect(preprocessFrame).toContain("unpacking the vulnerable binary")
    expect(preprocessFrame).not.toContain("codeql server responded to ping")
    preprocessRender.renderer.destroy()

    store.setState("view", "selectedScopeId", "mcp-preflight")
    const preflightRender = await testRender(
      () => <Dashboard state={store.state} setState={store.setState} stopBackend={() => undefined} />,
      { width: 160, height: 40 },
    )
    await preflightRender.renderOnce()
    const preflightFrame = preflightRender.captureCharFrame()
    expect(preflightFrame).toContain("codeql server responded to ping")
    expect(preflightFrame).not.toContain("unpacking the vulnerable binary")
    preflightRender.renderer.destroy()
  })

  test("shows a live-computed elapsed time on first render, not the backend's stale 0", async () => {
    // Regression test: `run.elapsedSeconds` only ever gets a value from the
    // backend's own run.completed/run.failed event — during the run itself
    // it stays at 0 forever unless the header computes its own "started at
    // -> now" duration client-side.
    const store = populatedStore()
    store.setState("run", "status", "running")
    store.setState("run", "startedAt", new Date(Date.now() - 5000).toISOString())
    expect(store.state.run.elapsedSeconds).toBe(0)
    const setup = await testRender(
      () => <Dashboard state={store.state} setState={store.setState} stopBackend={() => undefined} />,
      { width: 160, height: 45 },
    )
    destroy = () => setup.renderer.destroy()
    await setup.renderOnce()
    const frame = setup.captureCharFrame()
    expect(frame).not.toContain("· 0s")
    expect(frame).toMatch(/·\s*[45]s/)
  })

  test("resize preserves the selected scope", async () => {
    const { store, setup } = await renderDashboard(160, 45)
    setup.resize(70, 22)
    await setup.renderOnce()
    expect(store.state.view.selectedScopeId).toBe("candidate:a")
  })

  test("clicking 'Jump to latest' scrolls the current tab in place, without switching tabs", async () => {
    // Regression test: the button used to force-switch to Activity even when
    // a different tab (Result/Full Log/Issues) was selected. The user wants
    // it to scroll whichever tab is already visible, in place.
    const store = populatedStore()
    store.setState("view", "selectedTab", "output")
    const setup = await testRender(
      () => <Dashboard state={store.state} setState={store.setState} stopBackend={() => undefined} />,
      { width: 160, height: 45 },
    )
    destroy = () => setup.renderer.destroy()
    await setup.renderOnce()
    const frame = setup.captureCharFrame()
    const line = frame.split("\n").findIndex((row) => row.includes("Jump to latest"))
    expect(line).toBeGreaterThanOrEqual(0)
    const column = frame.split("\n")[line]!.indexOf("Jump to latest") + 2
    await setup.mockMouse.click(column, line)
    expect(store.state.view.selectedTab).toBe("output")
  })

  test("hides the floating jump button on Activity by default, since it's the tab you're usually already following", async () => {
    // Activity assumes "caught up" until its own scroll report says
    // otherwise (matching its pre-existing newEventCount behavior); the
    // other three scrollable tabs default the other way — see the comment
    // on streamAtBottom/outputAtBottom/errorsAtBottom in app.tsx for why.
    const store = populatedStore()
    store.setState("view", "selectedTab", "logs")
    const setup = await testRender(
      () => <Dashboard state={store.state} setState={store.setState} stopBackend={() => undefined} />,
      { width: 160, height: 45 },
    )
    destroy = () => setup.renderer.destroy()
    await setup.renderOnce()
    const frame = setup.captureCharFrame()
    expect(frame).not.toContain("Jump to latest")
  })

  test("shows the floating jump button by default on Full Log and Issues", async () => {
    const store = populatedStore()
    for (const tab of ["stream", "errors"] as const) {
      store.setState("view", "selectedTab", tab)
      const setup = await testRender(
        () => <Dashboard state={store.state} setState={store.setState} stopBackend={() => undefined} />,
        { width: 160, height: 45 },
      )
      await setup.renderOnce()
      const frame = setup.captureCharFrame()
      expect(frame).toContain("Jump to latest")
      setup.renderer.destroy()
    }
  })
})
