import { afterEach, expect, test } from "bun:test"
import { testRender } from "@opentui/solid"

import { Dashboard } from "../src/app"
import { createFrontendStore, createInitialState, type OperationState, type ScopeState } from "../src/state"

let destroy: (() => void) | undefined

afterEach(() => {
  destroy?.()
  destroy = undefined
})

// Regression test for a real crash: a long agentic investigation can rack up
// thousands of tool/LLM call operations for one candidate. Before the entry
// cap in app.tsx, rendering all of them (Activity + Full Log, several
// native text buffers each) exhausted the renderer's native allocator and
// crashed the whole TUI with "Failed to create TextBuffer". This must stay
// bounded and must not throw, no matter how many operations pile up.
test("does not crash when a candidate scope has thousands of operations", async () => {
  const state = createInitialState()
  state.run.status = "running"
  state.view.selectedScopeId = "candidate:a"
  state.scopeOrder = ["candidate:a"]

  const operationIds: string[] = []
  const operationCount = 1500
  for (let index = 0; index < operationCount; index += 1) {
    const id = `op-${index}`
    operationIds.push(id)
    const operation: OperationState = {
      id,
      scopeId: "candidate:a",
      kind: index % 2 === 0 ? "llm" : "tool",
      name: `call_${index}`,
      status: "completed",
      startedAt: `2026-01-01T00:00:${String(index % 60).padStart(2, "0")}.000Z`,
      elapsedSeconds: 0.1,
      message: "done",
      details: {},
    }
    state.operations[id] = operation
  }
  const scope: ScopeState = {
    id: "candidate:a",
    parentId: null,
    candidateId: "a",
    group: "initial",
    name: "Candidate one",
    stage: "investigation",
    round: null,
    frontierRound: null,
    status: "running",
    createdOrder: 0,
    startedAt: null,
    completedAt: null,
    elapsedSeconds: 0,
    operationIds,
    artifactPaths: [],
    artifactTypes: {},
    errorCount: 0,
    warningCount: 0,
  }
  state.scopes["candidate:a"] = scope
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

  const store = createFrontendStore(state)
  const setup = await testRender(
    () => <Dashboard state={store.state} setState={store.setState} stopBackend={() => undefined} />,
    { width: 140, height: 40 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame().length).toBeGreaterThan(0)
})
