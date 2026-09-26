import { afterEach, expect, test } from "bun:test"
import { testRender } from "@opentui/solid"

import { StructuredView } from "../src/components/structured-view"

let destroy: (() => void) | undefined

afterEach(() => {
  destroy?.()
  destroy = undefined
})

test("renders artifact content as formatted JSON via a single native code element", async () => {
  const setup = await testRender(
    () => (
      <StructuredView
        id="test-view"
        value={[
          {
            path: "evidence-bundle.json",
            value: { cwe: "CWE-787", confidence: 0.94, tags: ["memory-safety"] },
          },
        ]}
        emptyMessage="No evidence artifact is ready."
      />
    ),
    { width: 100, height: 20 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain('"cwe"')
  expect(frame).toContain("CWE-787")
  expect(frame).toContain("confidence")
  expect(frame).toContain("memory-safety")
})

test("shows the empty message for an empty array", async () => {
  const setup = await testRender(
    () => <StructuredView id="test-view" value={[]} emptyMessage="No evidence artifact is ready." />,
    { width: 80, height: 10 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame()).toContain("No evidence artifact is ready.")
})

test("shows the empty message for null or undefined", async () => {
  const setup = await testRender(
    () => <StructuredView id="test-view" value={null} emptyMessage="Nothing here." />,
    { width: 80, height: 10 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame()).toContain("Nothing here.")
})

test("renders an embedded code diff as readable text", async () => {
  const diff = ["  output = emitter->output;", "-  col_decay_time = 0;", "+  col_decay_time = 2834432;"].join(
    "\n",
  )
  const setup = await testRender(
    () => <StructuredView id="test-view" value={{ code: diff }} emptyMessage="No evidence." />,
    { width: 100, height: 10 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain("output = emitter->output;")
  expect(frame).toContain("col_decay_time = 0;")
  expect(frame).toContain("col_decay_time = 2834432;")
})

test("does not crash on a pathologically large artifact, since it is one native element regardless of size", async () => {
  // Regression test: the old line-per-node JSON tree allocated one native
  // text buffer per line, and a huge artifact could exhaust the renderer's
  // native allocator ("Failed to create TextBuffer" / "Failed to create
  // native renderable"). Rendering via a single <code> element must stay
  // safe no matter how large the artifact is.
  const huge = { tags: Array.from({ length: 20000 }, (_value, index) => `tag-${index}`) }
  const setup = await testRender(
    () => <StructuredView id="test-view" value={huge} emptyMessage="No evidence." />,
    { width: 100, height: 20 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame().length).toBeGreaterThan(0)
})

test("registers a jump-to-bottom callback", async () => {
  let jump: (() => void) | undefined
  const setup = await testRender(
    () => (
      <StructuredView
        id="test-view"
        value={{ a: 1 }}
        emptyMessage="No evidence."
        registerJump={(value) => {
          jump = value
        }}
      />
    ),
    { width: 80, height: 10 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(jump).toBeDefined()
  expect(() => jump?.()).not.toThrow()
})

test("draws unhighlighted JSON in the theme text color, not the renderer default", async () => {
  const setup = await testRender(
    () => (
      <StructuredView
        id="test-view"
        value={[{ path: "state.json", value: { conclusion: "rejected" } }]}
        emptyMessage="Nothing here."
      />
    ),
    { width: 80, height: 10 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const spans = setup.captureSpans().lines.flatMap((line) => line.spans)
  const span = spans.find((candidate) => candidate.text.includes("conclusion"))
  expect(span).toBeDefined()
  expect(span!.fg.toInts().slice(0, 3)).not.toEqual([255, 255, 255])
})
