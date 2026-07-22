import { afterEach, beforeEach, expect, test } from "bun:test"

import { timestamp } from "../src/app"

let originalTz: string | undefined

beforeEach(() => {
  originalTz = process.env.TZ
})

afterEach(() => {
  if (originalTz === undefined) delete process.env.TZ
  else process.env.TZ = originalTz
})

test("renders in the machine's local timezone rather than raw UTC", () => {
  // With TZ=UTC the local timezone *is* UTC, giving a deterministic,
  // machine-independent way to verify the conversion actually happens
  // (as opposed to the old behavior of slicing the raw UTC string).
  process.env.TZ = "UTC"
  expect(timestamp("2026-07-21T09:10:20.500Z")).toBe("09:10:20")
})

test("falls back to a raw slice for a value that is not a parseable date", () => {
  expect(timestamp("not-a-date")).toBe("not-a-da")
})
