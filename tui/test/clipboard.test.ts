import { describe, expect, test } from "bun:test"

import { copyText, stripAnsi } from "../src/services/clipboard"

describe("clipboard service", () => {
  test("strips ANSI without changing indentation or newlines", () => {
    expect(stripAnsi("\u001b[31mline\u001b[0m\n  child")).toBe("line\n  child")
  })

  test("uses the renderer clipboard when OSC 52 is supported", async () => {
    let rendererValue = ""
    let fallbackCalled = false
    const copied = await copyText(
      {
        copyToClipboardOSC52(value) {
          rendererValue = value
          return true
        },
      },
      "\u001b[1mselected\u001b[0m",
      async () => {
        fallbackCalled = true
      },
    )
    expect(copied).toBe("selected")
    expect(rendererValue).toBe("selected")
    expect(fallbackCalled).toBe(false)
  })

  test("falls back to clipboardy-compatible writer", async () => {
    let value = ""
    await copyText(
      { copyToClipboardOSC52: () => false },
      "first\n  second",
      async (text) => {
        value = text
      },
    )
    expect(value).toBe("first\n  second")
  })
})
