import { afterEach, expect, test } from "bun:test"
import { testRender } from "@opentui/solid"

import { FindingCard } from "../src/components/finding-card"
import type { FindingView } from "../src/report"

let destroy: (() => void) | undefined

afterEach(() => {
  destroy?.()
  destroy = undefined
})

function baseFinding(confidence: number): FindingView {
  return {
    severity: "high",
    verified: true,
    functionName: "parse_packet",
    callChain: [],
    attackVectors: [],
    confidence,
  }
}

async function renderConfidenceLine(confidence: number): Promise<string> {
  const setup = await testRender(
    () => <FindingCard index={1} finding={baseFinding(confidence)} />,
    { width: 100, height: 20 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  const line = frame.split("\n").find((row) => row.includes("Confidence"))
  if (!line) throw new Error("Confidence line not found in rendered frame")
  return line
}

test("still shows a sliver of track at 95% confidence, instead of reading as a full bar", async () => {
  // Regression test: rounding 0.95 * 10 to the nearest segment (9.5 -> 10)
  // used to fill the whole bar, making 95% look indistinguishable from
  // 100%. Flooring keeps at least one unfilled segment until it's exactly 1.0.
  const line = await renderConfidenceLine(0.95)
  expect((line.match(/█/g) ?? []).length).toBe(9)
  expect((line.match(/░/g) ?? []).length).toBe(1)
  expect(line).toContain("95%")
})

test("fills the entire bar only at exactly 100% confidence", async () => {
  const line = await renderConfidenceLine(1.0)
  expect((line.match(/█/g) ?? []).length).toBe(10)
  expect((line.match(/░/g) ?? []).length).toBe(0)
  expect(line).toContain("100%")
})

test("a mid-range confidence still floors to its own segment count", async () => {
  const line = await renderConfidenceLine(0.63)
  expect((line.match(/█/g) ?? []).length).toBe(6)
  expect((line.match(/░/g) ?? []).length).toBe(4)
})
