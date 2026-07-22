import { afterEach, describe, expect, test } from "bun:test"
import { testRender } from "@opentui/solid"

import { DetailTabs } from "../src/components/detail-tabs"
import type { DetailTab, WorkUnitItem } from "../src/components/types"
import { WorkUnitList } from "../src/components/work-unit-list"

let destroy: (() => void) | undefined

afterEach(() => {
  destroy?.()
  destroy = undefined
})

const items: WorkUnitItem[] = [
  { id: "one", scopeId: "scope-one", prefix: "✓01", name: "One", description: "system", status: "completed", group: "system" },
  { id: "two", scopeId: "scope-two", prefix: "●C01", name: "Two", description: "candidate", status: "running", group: "candidates" },
]

describe("keyboard interactions", () => {
  test("arrow changes work unit and Enter opens it", async () => {
    let changed = ""
    let opened = ""
    const setup = await testRender(
      () => (
        <WorkUnitList
          items={items}
          selectedId="one"
          focused
          showDescriptions
          summary="1 candidate · 1 active"
          onChange={(id) => {
            changed = id
          }}
          onOpen={(id) => {
            opened = id
          }}
        />
      ),
      { width: 50, height: 10 },
    )
    destroy = () => setup.renderer.destroy()
    setup.mockInput.pressArrow("down")
    setup.mockInput.pressEnter()
    expect(changed).toBe("two")
    expect(opened).toBe("two")
  })

  test("arrow and Enter change the active tab", async () => {
    let selected: DetailTab = "Activity"
    const setup = await testRender(
      () => (
        <DetailTabs
          value={selected}
          focused
          onChange={(tab) => {
            selected = tab
          }}
        />
      ),
      { width: 60, height: 4 },
    )
    destroy = () => setup.renderer.destroy()
    setup.mockInput.pressArrow("right")
    setup.mockInput.pressEnter()
    expect(String(selected)).toBe("Full Log")
  })
})

describe("mouse interactions", () => {
  // Both of these are regression tests: the built-in <select>/<tab_select>
  // renderables never wire up mouse handling at all (confirmed by reading
  // @opentui/core — only handleKeyPress exists), so a click on either
  // silently did nothing until each was replaced with a custom row that
  // attaches its own onMouseDown.
  test("clicking a work unit row opens it", async () => {
    let opened = ""
    const setup = await testRender(
      () => (
        <WorkUnitList
          items={items}
          selectedId="one"
          focused
          showDescriptions
          summary="1 candidate · 1 active"
          onChange={() => {}}
          onOpen={(id) => {
            opened = id
          }}
        />
      ),
      { width: 50, height: 10 },
    )
    destroy = () => setup.renderer.destroy()
    await setup.renderOnce()
    const frame = setup.captureCharFrame()
    const rowLine = frame.split("\n").findIndex((line) => line.includes("Two"))
    await setup.mockMouse.click(4, rowLine)
    expect(opened).toBe("two")
  })

  test("clicking a tab selects it", async () => {
    let selected: DetailTab = "Activity"
    const setup = await testRender(
      () => <DetailTabs value={selected} focused onChange={(tab) => (selected = tab)} />,
      { width: 80, height: 4 },
    )
    destroy = () => setup.renderer.destroy()
    await setup.renderOnce()
    // "Result" is the third tab (Activity, Full Log, Result), each 14
    // columns wide, so its label starts at column 28.
    await setup.mockMouse.click(29, 0)
    expect(String(selected)).toBe("Result")
  })
})
