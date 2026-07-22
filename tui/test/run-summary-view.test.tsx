import { afterEach, expect, test } from "bun:test"
import { testRender } from "@opentui/solid"

import { RunSummaryView } from "../src/components/run-summary-view"

let destroy: (() => void) | undefined

afterEach(() => {
  destroy?.()
  destroy = undefined
})

test("shows live progress stats while the run is still going, with no final metrics yet", async () => {
  const setup = await testRender(
    () => (
      <RunSummaryView
        status="running"
        phase="Analyzing 3 candidates"
        elapsedSeconds={65.4}
        candidateTotal={8}
        candidateCompleted={2}
        activeCandidates={3}
        activeOperations={5}
        issueCount={1}
        liveLlmCalls={24}
        liveToolCalls={57}
        model="gpt-4o"
        baseUrl="https://api.example.com/v1"
        liveInputTokens={125000}
        liveOutputTokens={8000}
        liveCachedTokens={25000}
        qualityScore={null}
        findingCount={null}
        llmUsage={null}
        ganttRows={[]}
      />
    ),
    { width: 100, height: 45 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain("Run Progress")
  expect(frame).toContain("Analyzing 3 candidates")
  expect(frame).toContain("1m 05s")
  expect(frame).toContain("2/8")
  expect(frame).toContain("3 active")
  expect(frame).toContain("24")
  expect(frame).toContain("57")
  expect(frame).toContain("LLM Configuration")
  expect(frame).toContain("gpt-4o")
  expect(frame).toContain("https://api.example.com/v1")
  expect(frame).toContain("125,000")
  expect(frame).toContain("20% cached")
  expect(frame).toContain("8,000")
  expect(frame).toContain("Final report metrics appear here once analysis completes.")
  expect(frame).not.toContain("Final Report Metrics")
})

test("hides the LLM Configuration panel until a model has actually been seen", async () => {
  const setup = await testRender(
    () => (
      <RunSummaryView
        status="running"
        phase="Starting up"
        elapsedSeconds={0}
        candidateTotal={0}
        candidateCompleted={0}
        activeCandidates={0}
        activeOperations={0}
        issueCount={0}
        liveLlmCalls={0}
        liveToolCalls={0}
        model={null}
        baseUrl={null}
        liveInputTokens={0}
        liveOutputTokens={0}
        liveCachedTokens={0}
        qualityScore={null}
        findingCount={null}
        llmUsage={null}
        ganttRows={[]}
      />
    ),
    { width: 100, height: 45 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).not.toContain("LLM Configuration")
  expect(frame).not.toContain("Workflow Timeline")
})

test("shows final report metrics once quality score, findings, and LLM usage are populated", async () => {
  const setup = await testRender(
    () => (
      <RunSummaryView
        status="completed"
        phase="Analysis complete"
        elapsedSeconds={300}
        candidateTotal={8}
        candidateCompleted={8}
        activeCandidates={0}
        activeOperations={0}
        issueCount={0}
        liveLlmCalls={120}
        liveToolCalls={340}
        model="gpt-4o"
        baseUrl="https://api.example.com/v1"
        liveInputTokens={500000}
        liveOutputTokens={20000}
        liveCachedTokens={100000}
        qualityScore={0.91}
        findingCount={4}
        llmUsage={{
          calls: 120,
          promptTokens: 500000,
          completionTokens: 20000,
          totalTokens: 520000,
          cachedPromptTokens: 100000,
          reasoningTokens: 5000,
        }}
        ganttRows={[]}
      />
    ),
    { width: 100, height: 45 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain("Final Report Metrics")
  expect(frame).toContain("91%")
  expect(frame).toContain("Findings")
  expect(frame).toContain("500,000")
  expect(frame).toContain("20% cached")
  expect(frame).not.toContain("appear here once analysis completes")
})

test("renders a Gantt-style bar per workflow row, scaled against total elapsed time", async () => {
  const setup = await testRender(
    () => (
      <RunSummaryView
        status="running"
        phase="Analyzing 1 candidate"
        elapsedSeconds={100}
        candidateTotal={1}
        candidateCompleted={0}
        activeCandidates={1}
        activeOperations={2}
        issueCount={0}
        liveLlmCalls={10}
        liveToolCalls={20}
        model={null}
        baseUrl={null}
        liveInputTokens={0}
        liveOutputTokens={0}
        liveCachedTokens={0}
        qualityScore={null}
        findingCount={null}
        llmUsage={null}
        ganttRows={[
          {
            id: "scope:preprocessing",
            label: "Preprocessing binaries",
            group: "system",
            status: "completed",
            startOffsetSeconds: 0,
            durationSeconds: 10,
          },
          {
            id: "candidate:a",
            label: "parse_packet",
            group: "candidates",
            status: "running",
            startOffsetSeconds: 10,
            durationSeconds: 90,
          },
        ]}
      />
    ),
    { width: 100, height: 45 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain("Workflow Timeline")
  expect(frame).toContain("Preprocessing…")
  expect(frame).toContain("parse_packet")
  const barLine = frame.split("\n").find((line) => line.includes("parse_packet"))
  expect(barLine).toBeDefined()
  expect(barLine).toContain("█")
})
