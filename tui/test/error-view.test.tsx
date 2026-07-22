import { afterEach, expect, test } from "bun:test"
import { testRender } from "@opentui/solid"

import { ErrorView } from "../src/components/error-view"

let destroy: (() => void) | undefined

afterEach(() => {
  destroy?.()
  destroy = undefined
})

test("renders a minimal error entry with no optional metadata at all", async () => {
  // Regression test: every optional line (metadata, failure category /
  // checkpoint, stack trace) used to be a bare <Show> sibling under a <box>,
  // which crashes this renderer with "Orphan text error" the moment any of
  // them has nothing to render — i.e. on almost any real error, since none
  // of these fields are guaranteed to be present.
  const setup = await testRender(
    () => <ErrorView errors={[{ id: "1", message: "boom" }]} />,
    { width: 80, height: 20 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame()).toContain("boom")
})

test("renders full metadata, category, checkpoint, and a toggleable stack trace", async () => {
  const setup = await testRender(
    () => (
      <ErrorView
        errors={[
          {
            id: "1",
            timestamp: "09:10:20",
            scope: "candidate:a",
            candidate: "a",
            stage: "investigation",
            round: 2,
            errorType: "error",
            message: "LLM call failed",
            failureCategory: "timeout",
            checkpointPath: "analysis-state.json",
            stackTrace: "Traceback: boom at line 42",
          },
        ]}
      />
    ),
    { width: 100, height: 20 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain("LLM call failed")
  expect(frame).toContain("candidate:a")
  expect(frame).toContain("timeout")
  expect(frame).toContain("Show stack trace")
  expect(frame).not.toContain("Traceback: boom at line 42")
})

test("shows an empty state when there are no errors", async () => {
  const setup = await testRender(() => <ErrorView errors={[]} />, { width: 80, height: 10 })
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame()).toContain("No errors for this scope.")
})
