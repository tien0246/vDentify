import { testRender } from "@opentui/solid"

import { Dashboard } from "../src/app"
import { createFrontendStore, createInitialState } from "../src/state"

function screenshotStore() {
  const state = createInitialState()
  state.run.runId = "run-7f9a2c"
  state.run.status = "running"
  state.run.currentPhase = "Candidate analysis"
  state.run.candidateTotal = 3
  state.run.candidateCompleted = 1
  state.run.elapsedSeconds = 84.2
  state.view.selectedScopeId = "candidate:parser:investigation:r2"
  state.scopeOrder = [
    "preprocessing",
    "mcp-preflight",
    "candidate:parser:work-orders:r1",
    "candidate:parser:investigation:r2",
    "candidate:decoder:investigation:r1",
    "candidate:allocator:classification:r1",
    "report:writer",
  ]
  const base = {
    parentId: null,
    candidateId: null,
    stage: "system",
    round: null,
    frontierRound: null,
    createdOrder: 0,
    startedAt: "2026-07-21T09:10:00Z",
    completedAt: null,
    elapsedSeconds: 0,
    operationIds: [] as string[],
    artifactPaths: [] as string[],
    artifactTypes: {} as Record<string, string>,
    errorCount: 0,
    warningCount: 0,
  }
  state.scopes.preprocessing = {
    ...base,
    id: "preprocessing",
    group: "preprocessing",
    name: "Binary preprocessing",
    status: "completed",
    elapsedSeconds: 31.4,
  }
  state.scopes["mcp-preflight"] = {
    ...base,
    id: "mcp-preflight",
    group: "system",
    name: "MCP preflight",
    status: "completed",
    createdOrder: 1,
    elapsedSeconds: 1.2,
  }
  state.scopes["candidate:parser:investigation:r2"] = {
    ...base,
    id: "candidate:parser:investigation:r2",
    candidateId: "parser",
    group: "initial",
    name: "parse_record · Investigation R2",
    stage: "investigation",
    round: 2,
    status: "running",
    createdOrder: 2,
    operationIds: ["llm-1", "tool-1", "llm-2"],
    artifactPaths: ["evidence-bundle.json"],
    artifactTypes: { "evidence-bundle.json": "evidence_bundle" },
  }
  state.scopes["candidate:parser:work-orders:r1"] = {
    ...base,
    id: "candidate:parser:work-orders:r1",
    candidateId: "parser",
    group: "initial",
    name: "Evidence requests R1",
    stage: "work-orders",
    round: 1,
    status: "completed",
    createdOrder: 2,
  }
  state.scopes["candidate:decoder:investigation:r1"] = {
    ...base,
    id: "candidate:decoder:investigation:r1",
    candidateId: "decoder",
    group: "initial",
    name: "decode_frame · Investigation R1",
    stage: "investigation",
    round: 1,
    status: "running",
    createdOrder: 3,
  }
  state.scopes["candidate:allocator:classification:r1"] = {
    ...base,
    id: "candidate:allocator:classification:r1",
    candidateId: "allocator",
    group: "initial",
    name: "Classification R1",
    stage: "classification",
    round: 1,
    status: "completed",
    createdOrder: 4,
    artifactPaths: ["evidence-bundle.json"],
    artifactTypes: { "evidence-bundle.json": "evidence_bundle" },
  }
  state.scopes["report:writer"] = {
    ...base,
    id: "report:writer",
    group: "report",
    name: "Final report",
    stage: "writer",
    status: "pending",
    createdOrder: 5,
  }
  state.candidates.parser = {
    id: "parser",
    functionName: "parse_record",
    beforeAddress: "0x401920",
    afterAddress: "0x4019b0",
    similarity: 0.83,
    confidence: 0.97,
    origin: "initial",
    order: 0,
    frontierRound: null,
    status: "investigating",
  }
  state.candidates.decoder = {
    ...state.candidates.parser,
    id: "decoder",
    functionName: "decode_frame",
    beforeAddress: "0x402310",
    afterAddress: "0x402370",
    order: 1,
  }
  state.candidates.allocator = {
    ...state.candidates.parser,
    id: "allocator",
    functionName: "resize_buffer",
    beforeAddress: "0x403110",
    afterAddress: "0x403190",
    order: 2,
    status: "verified",
  }
  state.candidateOrder = ["parser", "decoder", "allocator"]
  state.operations["llm-1"] = {
    id: "llm-1",
    scopeId: "candidate:parser:investigation:r2",
    kind: "llm",
    name: "candidate_analyst",
    status: "completed",
    startedAt: "2026-07-21T09:10:20Z",
    elapsedSeconds: 6.2,
    message: "Candidate evidence analyzed",
    details: {},
  }
  state.operations["tool-1"] = {
    ...state.operations["llm-1"],
    id: "tool-1",
    kind: "tool",
    name: "trace_value_flow",
    elapsedSeconds: 1.8,
    message: "3 bounded paths returned",
  }
  state.operations["llm-2"] = {
    ...state.operations["llm-1"],
    id: "llm-2",
    name: "candidate_classifier",
    status: "running",
    elapsedSeconds: 0,
    message: "Comparing scoped CWE hypotheses",
  }
  return createFrontendStore(state)
}

function multiAgentScreenshotStore() {
  const store = screenshotStore()
  const names = ["decode_frame", "resize_buffer", "hash_update", "session_renew", "parse_header"]
  let order = 3
  for (const [index, name] of names.entries()) {
    const id = `frontier-${index}`
    const scopeId = `candidate:${id}:investigation:r1`
    store.setState("scopes", scopeId, {
      id: scopeId,
      parentId: null,
      candidateId: id,
      group: "frontier",
      name: `${name} · Investigation R1`,
      stage: "investigation",
      round: 1,
      frontierRound: 1,
      status: "running",
      createdOrder: order++,
      startedAt: "2026-07-21T09:10:05Z",
      completedAt: null,
      elapsedSeconds: 4 + index * 11,
      operationIds: [],
      artifactPaths: [],
      artifactTypes: {},
      errorCount: 0,
      warningCount: 0,
    })
    store.setState("scopeOrder", [...store.state.scopeOrder, scopeId])
    store.setState("candidates", id, {
      id,
      functionName: name,
      beforeAddress: `0x40${(2000 + index * 16).toString(16)}`,
      afterAddress: `0x40${(2100 + index * 16).toString(16)}`,
      similarity: 0.8,
      confidence: 0.9,
      origin: "frontier",
      order: 3 + index,
      frontierRound: 1,
      status: "investigating",
    })
    store.setState("candidateOrder", [...store.state.candidateOrder, id])
  }
  store.setState("view", "selectedScopeId", "candidate:frontier-0:investigation:r1")
  return store
}

for (const [name, width, height, buildStore] of [
  ["wide", 160, 45, screenshotStore],
  ["compact", 110, 30, screenshotStore],
  ["narrow", 70, 22, screenshotStore],
  ["multi-agent", 160, 50, multiAgentScreenshotStore],
] as const) {
  const store = buildStore()
  const setup = await testRender(
    () => (
      <Dashboard
        state={store.state}
        setState={store.setState}
        stopBackend={() => undefined}
      />
    ),
    { width, height },
  )
  await setup.renderOnce()
  const output = `${import.meta.dir}/../../docs/screenshots/vdentify-${name}.txt`
  await Bun.write(output, setup.captureCharFrame())
  setup.renderer.destroy()
}
