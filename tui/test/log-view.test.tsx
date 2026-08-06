import { afterEach, expect, test } from "bun:test"
import { testRender } from "@opentui/solid"

import { LogView } from "../src/components/log-view"

let destroy: (() => void) | undefined

afterEach(() => {
  destroy?.()
  destroy = undefined
})

test("hides the detail line when the message just repeats the operation name", async () => {
  const setup = await testRender(
    () => (
      <LogView
        entries={[
          {
            id: "1",
            timestamp: "09:10:20",
            kind: "TOOL",
            name: "get_pseudocode",
            status: "completed",
            message: "get_pseudocode",
          },
        ]}
        focused
      />
    ),
    { width: 80, height: 10 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain("get_pseudocode")
  // Only one occurrence: the name on the header line, not a second repeated
  // "get_pseudocode" line below it.
  expect(frame.split("get_pseudocode").length - 1).toBe(1)
})

test("hides the detail line for generic boilerplate completion messages", async () => {
  const setup = await testRender(
    () => (
      <LogView
        entries={[
          {
            id: "1",
            timestamp: "09:10:20",
            kind: "LLM",
            name: "candidate_analyst",
            status: "completed",
            message: "LLM call completed",
          },
        ]}
        focused
      />
    ),
    { width: 80, height: 10 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame()).not.toContain("LLM call completed")
})

test("still shows a message that adds real information beyond the header", async () => {
  const setup = await testRender(
    () => (
      <LogView
        entries={[
          {
            id: "1",
            timestamp: "09:10:20",
            kind: "TOOL",
            name: "trace_value_flow",
            status: "completed",
            message: "3 bounded paths returned",
          },
        ]}
        focused
      />
    ),
    { width: 80, height: 10 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame()).toContain("3 bounded paths returned")
})

test("clicking an operation row opens it in Full Log", async () => {
  let opened = ""
  const setup = await testRender(
    () => (
      <LogView
        entries={[
          {
            id: "op-1",
            timestamp: "09:10:20",
            kind: "LLM",
            name: "candidate_classifier",
            status: "running",
          },
        ]}
        focused
        onOpenInFullLog={(id) => {
          opened = id
        }}
      />
    ),
    { width: 80, height: 10 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  await setup.mockMouse.click(2, 0)
  expect(opened).toBe("op-1")
})

test("renders a plain LOG-kind entry (backend/diagnostic line) without crashing", async () => {
  const setup = await testRender(
    () => (
      <LogView
        entries={[
          { id: "1", timestamp: "09:10:20", kind: "LOG", name: "log", status: "info", message: "hello" },
        ]}
        focused
      />
    ),
    { width: 80, height: 10 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame()).toContain("hello")
})
