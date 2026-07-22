import { afterEach, describe, expect, test } from "bun:test"
import { testRender } from "@opentui/solid"

import { WorkUnitList, sanitizeDisplayText, windowCandidateRows } from "../src/components/work-unit-list"
import type { WorkUnitItem } from "../src/components/types"

function candidateItem(id: string): WorkUnitItem {
  return {
    id,
    scopeId: `scope-${id}`,
    prefix: "●C01",
    name: `fn_${id}`,
    description: "Investigation · running",
    status: "running",
    group: "candidates",
  }
}

describe("windowCandidateRows", () => {
  test("returns every item unchanged when under the cap", () => {
    const items = Array.from({ length: 50 }, (_value, index) => candidateItem(String(index)))
    expect(windowCandidateRows(items, "5")).toEqual(items)
  })

  test("caps a huge list to a window around the cursor", () => {
    const items = Array.from({ length: 1000 }, (_value, index) => candidateItem(String(index)))
    const windowed = windowCandidateRows(items, "500")
    expect(windowed.length).toBeLessThan(items.length)
    expect(windowed.some((item) => item.id === "500")).toBe(true)
  })

  test("windows around the end of the list when there is no cursor match", () => {
    const items = Array.from({ length: 1000 }, (_value, index) => candidateItem(String(index)))
    const windowed = windowCandidateRows(items, undefined)
    expect(windowed[windowed.length - 1]?.id).toBe("999")
  })

  test("every item becomes reachable as the cursor sweeps across the full list", () => {
    // The whole point of windowing (vs. dropping old entries) is that the
    // user can still navigate to any candidate — the window must recenter
    // to include whichever one is currently focused.
    const items = Array.from({ length: 1000 }, (_value, index) => candidateItem(String(index)))
    for (const index of [0, 1, 250, 500, 750, 998, 999]) {
      const windowed = windowCandidateRows(items, String(index))
      expect(windowed.some((item) => item.id === String(index))).toBe(true)
    }
  })
})

describe("sanitizeDisplayText", () => {
  test("passes short, plain text through unchanged", () => {
    expect(sanitizeDisplayText("parse_record")).toBe("parse_record")
  })

  test("truncates pathologically long content with an ellipsis", () => {
    const long = "a".repeat(500)
    const result = sanitizeDisplayText(long, 120)
    expect(result.length).toBe(120)
    expect(result.endsWith("…")).toBe(true)
  })

  test("strips control characters that could break the native text buffer", () => {
    expect(sanitizeDisplayText("bad\x00name\x1F")).toBe("badname")
  })
})

let destroy: (() => void) | undefined

afterEach(() => {
  destroy?.()
  destroy = undefined
})

test("renders a candidate with a pathologically long function name without crashing", async () => {
  // Regression test for a real crash ("Failed to create TextBuffer") caused
  // by rendering an unbounded binary symbol name directly into a <text>.
  const items: WorkUnitItem[] = [
    {
      id: "one",
      scopeId: "scope-one",
      prefix: "●C01",
      name: `_ZN${"VeryLongMangledCppTemplateName".repeat(20)}E`,
      description: "Investigation R1 · running",
      status: "running",
      group: "candidates",
    },
  ]
  const setup = await testRender(
    () => (
      <WorkUnitList
        items={items}
        selectedId="one"
        focused
        showDescriptions
        summary="1 candidate · 1 active"
        onChange={() => {}}
        onOpen={() => {}}
      />
    ),
    { width: 60, height: 10 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame()).toContain("…")
})

test("does not crash when a frontier-expansion run produces hundreds of candidates", async () => {
  // Regression test: every candidate ever created is a permanently-mounted
  // sidebar row, unlike a chronological log where old entries can be
  // dropped — before windowing, a run with heavy frontier expansion could
  // exhaust the renderer's native allocator the same way an unbounded
  // Activity/Full Log did ("Failed to create TextBuffer").
  const items: WorkUnitItem[] = Array.from({ length: 1200 }, (_value, index) => candidateItem(String(index)))
  const setup = await testRender(
    () => (
      <WorkUnitList
        items={items}
        selectedId="1199"
        focused
        showDescriptions
        summary="1200 candidates"
        onChange={() => {}}
        onOpen={() => {}}
      />
    ),
    { width: 60, height: 20 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame().length).toBeGreaterThan(0)
})
