import { afterEach, expect, test } from "bun:test"
import { testRender } from "@opentui/solid"

import { StreamView } from "../src/components/stream-view"

let destroy: (() => void) | undefined

afterEach(() => {
  destroy?.()
  destroy = undefined
})

test("shows the full, untruncated response for an LLM call, without the prompt", async () => {
  // Longer than the 500-char preview used elsewhere (agents/llm_hooks.py's
  // response_preview), with a distinctive tail so truncation is detectable.
  const longResponse = `${"x".repeat(550)}END_OF_RESPONSE_MARKER`
  const setup = await testRender(
    () => (
      <StreamView
        entries={[
          {
            id: "call-1",
            kind: "llm",
            name: "candidate_analyst",
            status: "completed",
            pair: {
              callId: "call-1",
              kind: "llm",
              request: { model: "gpt-5", messages: [{ role: "user", content: "analyze this" }] },
              response: { response: longResponse, usage: { output_tokens: 900 } },
            },
          },
        ]}
      />
    ),
    { width: 160, height: 60 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  // The prompt repeats most of the system/context prompt on every call —
  // far more noise than signal — so it's intentionally not shown at all.
  expect(frame).not.toContain("analyze this")
  expect(frame).not.toContain("Prompt")
  // The response wraps across several terminal lines at this width, so a
  // literal substring match on the raw string would fail even when nothing
  // was truncated — check the tail marker survived instead, proving the
  // full 550+ character response rendered past where a 500-char preview
  // would have cut it off.
  expect(frame.replace(/\s+/g, "")).toContain("END_OF_RESPONSE_MARKER")
})

test("shows a placeholder when nothing has run yet", async () => {
  const setup = await testRender(() => <StreamView entries={[]} />, { width: 80, height: 10 })
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame()).toContain("No LLM or tool call recorded yet")
})

test("shows tool call arguments and output distinctly from an error", async () => {
  const setup = await testRender(
    () => (
      <StreamView
        entries={[
          {
            id: "call-2",
            kind: "tool",
            name: "trace_value_flow",
            status: "failed",
            pair: {
              callId: "call-2",
              kind: "tool",
              request: { tool_name: "trace_value_flow", arguments: { address: "0x401920" } },
              error: { error: "codeql server timed out" },
            },
          },
        ]}
      />
    ),
    { width: 160, height: 40 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain("0x401920")
  expect(frame).toContain("codeql server timed out")
})

test("accepts a focusedId (jumped to from Activity) without crashing, for any or no match", async () => {
  const entries = [
    { id: "op-1", kind: "llm", name: "candidate_analyst", status: "completed" },
    { id: "op-2", kind: "tool", name: "get_pseudocode", status: "completed" },
  ]
  const matching = await testRender(
    () => <StreamView entries={entries} focusedId="op-2" />,
    { width: 120, height: 20 },
  )
  await matching.renderOnce()
  expect(matching.captureCharFrame()).toContain("get_pseudocode")
  matching.renderer.destroy()

  const noMatch = await testRender(
    () => <StreamView entries={entries} focusedId="op-does-not-exist" />,
    { width: 120, height: 20 },
  )
  destroy = () => noMatch.renderer.destroy()
  await noMatch.renderOnce()
  expect(noMatch.captureCharFrame()).toContain("candidate_analyst")
})

test("jumps correctly to a far-down entry when the view isn't already scrolled to the top", async () => {
  // Regression test: the previous implementation scrolled to a hand-read
  // `target.y`, which is relative to the box's current on-screen position —
  // correct only by coincidence when the view happened to already be at the
  // top, and wrong (landing on an unrelated entry) from any other scroll
  // position. scrollChildIntoView computes the offset from the child's real
  // position in the scrollable content, so a second jump must land correctly
  // regardless of where the first jump left the scroll position.
  const entries = Array.from({ length: 40 }, (_value, index) => ({
    id: `op-${index}`,
    kind: index % 2 === 0 ? "llm" : "tool",
    name: `call_${index}`,
    status: "completed",
  }))
  let jumpToEntry: ((id: string) => void) | undefined
  const setup = await testRender(
    () => (
      <StreamView
        entries={entries}
        registerFocusJump={(value) => {
          jumpToEntry = value
        }}
      />
    ),
    { width: 120, height: 15 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()

  jumpToEntry?.("op-15")
  await setup.renderOnce()
  // First jump lands in the middle, moving the scroll well away from the top.
  expect(setup.captureCharFrame()).toContain("call_15")

  jumpToEntry?.("op-39")
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain("call_39")
  expect(frame).not.toContain("call_15")
})
