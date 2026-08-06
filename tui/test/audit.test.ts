import { describe, expect, test } from "bun:test"

import {
  auditPayload,
  formatAuditValue,
  formatCallStats,
  formatFlatObject,
  formatResponseText,
  formatTranscript,
  pairAuditRecords,
  pairEventBackedToolOperation,
  parseAuditNdjson,
} from "../src/audit"

describe("parseAuditNdjson", () => {
  test("parses one JSON object per line", () => {
    const text = '{"a":1}\n{"b":2}\n'
    expect(parseAuditNdjson(text)).toEqual([{ a: 1 }, { b: 2 }])
  })

  test("skips blank lines and malformed JSON without throwing", () => {
    const text = '{"a":1}\n\nnot json\n{"b":2}'
    expect(parseAuditNdjson(text)).toEqual([{ a: 1 }, { b: 2 }])
  })

  test("returns an empty array for empty input", () => {
    expect(parseAuditNdjson("")).toEqual([])
  })
})

describe("pairAuditRecords", () => {
  test("groups request and response sharing a call_id", () => {
    const records = [
      { event: "llm_request", call_id: "abc", model: "gpt" },
      { event: "llm_response", call_id: "abc", response: "hello" },
    ]
    const pairs = pairAuditRecords(records, "llm")
    expect(pairs.size).toBe(1)
    const pair = pairs.get("abc")
    expect(pair?.request?.model).toBe("gpt")
    expect(pair?.response?.response).toBe("hello")
    expect(pair?.error).toBeUndefined()
  })

  test("keeps distinct call_ids separate", () => {
    const records = [
      { event: "tool_request", call_id: "one", tool_name: "search" },
      { event: "tool_request", call_id: "two", tool_name: "read" },
    ]
    const pairs = pairAuditRecords(records, "tool")
    expect(pairs.size).toBe(2)
    expect(pairs.get("one")?.request?.tool_name).toBe("search")
    expect(pairs.get("two")?.request?.tool_name).toBe("read")
  })

  test("records an error event distinctly from a response", () => {
    const records = [
      { event: "tool_request", call_id: "abc", tool_name: "search" },
      { event: "tool_error", call_id: "abc", error: "boom" },
    ]
    const pair = pairAuditRecords(records, "tool").get("abc")
    expect(pair?.error?.error).toBe("boom")
    expect(pair?.response).toBeUndefined()
  })

  test("ignores rows without a string call_id", () => {
    const records = [{ event: "llm_request" }, { event: "llm_request", call_id: 5 }]
    expect(pairAuditRecords(records, "llm").size).toBe(0)
  })
})

describe("pairEventBackedToolOperation", () => {
  test("builds stream details for a completed targeted work order", () => {
    const pair = pairEventBackedToolOperation({
      id: "work-order-1",
      kind: "tool",
      status: "completed",
      elapsedSeconds: 1.25,
      message: "get_pseudocode",
      details: {
        arguments: { role: "before", function_name_or_address: "0x1000" },
        result_preview: '{"status":"success"}',
      },
    })

    expect(pair?.request?.arguments).toEqual({
      role: "before",
      function_name_or_address: "0x1000",
    })
    expect(pair?.response?.output).toBe('{"status":"success"}')
    expect(pair?.response?.elapsed_seconds).toBe(1.25)
  })

  test("builds stream errors for a failed targeted work order", () => {
    const pair = pairEventBackedToolOperation({
      id: "work-order-2",
      kind: "tool",
      status: "failed",
      elapsedSeconds: 0.5,
      message: "RuntimeError: selector resolved to 0 functions",
      details: { error_preview: "selector resolved to 0 functions" },
    })

    expect(pair?.error?.error).toBe("selector resolved to 0 functions")
    expect(pair?.response).toBeUndefined()
  })
})

describe("formatAuditValue", () => {
  test("passes strings through unchanged", () => {
    expect(formatAuditValue("hello")).toBe("hello")
  })

  test("pretty-prints objects", () => {
    expect(formatAuditValue({ a: 1 })).toBe('{\n  "a": 1\n}')
  })

  test("renders null/undefined as an empty string", () => {
    expect(formatAuditValue(null)).toBe("")
    expect(formatAuditValue(undefined)).toBe("")
  })

  test("truncates an oversized string instead of handing it whole to a native text buffer", () => {
    // A verbose tool schema or long decompiled-source diff can be large
    // enough to crash the renderer's native TextBuffer allocation — every
    // audit text field must be capped before it ever reaches a <text> node.
    const huge = "x".repeat(30_000)
    const result = formatAuditValue(huge)
    expect(result.length).toBeLessThan(huge.length)
    expect(result).toContain("truncated")
  })

  test("truncates an oversized object after JSON.stringify", () => {
    const huge = { items: Array.from({ length: 5000 }, (_value, index) => `item-${index}`) }
    const result = formatAuditValue(huge)
    expect(result.length).toBeLessThan(JSON.stringify(huge, null, 2).length)
    expect(result).toContain("truncated")
  })
})

describe("auditPayload", () => {
  test("strips envelope fields shared by every audit row", () => {
    const record = {
      run_id: "r1",
      timestamp: 123,
      event: "llm_request",
      call_id: "abc",
      model: "gpt",
      messages: [{ role: "user", content: "hi" }],
    }
    expect(auditPayload(record)).toBe(
      formatAuditValue({ model: "gpt", messages: [{ role: "user", content: "hi" }] }),
    )
  })

  test("returns an empty string when there is no record", () => {
    expect(auditPayload(undefined)).toBe("")
  })
})

describe("formatTranscript", () => {
  test("renders role/content messages as readable turns, not a JSON array", () => {
    const messages = [
      { role: "system", content: "You are a candidate analyst." },
      { role: "user", content: "Analyze parse_record." },
    ]
    expect(formatTranscript(messages)).toBe(
      "[system]\nYou are a candidate analyst.\n\n[user]\nAnalyze parse_record.",
    )
  })

  test("falls back to formatAuditValue for non-array input", () => {
    expect(formatTranscript("not an array")).toBe("not an array")
  })

  test("falls back per-entry when a message has no role/content shape", () => {
    const messages = [{ role: "user", content: "hi" }, "unexpected string entry"]
    expect(formatTranscript(messages)).toBe("[user]\nhi\n\nunexpected string entry")
  })

  test("truncates a single message whose own content is oversized", () => {
    const messages = [{ role: "user", content: "x".repeat(30_000) }]
    const result = formatTranscript(messages)
    expect(result.length).toBeLessThan(30_000)
    expect(result).toContain("truncated")
  })
})

describe("formatResponseText", () => {
  test("unwraps a plain string field with no surrounding JSON quoting", () => {
    const record = { response: "The bounds check guards the write.", usage: { output_tokens: 12 } }
    expect(formatResponseText(record, "response")).toBe("The bounds check guards the write.")
  })

  test("pretty-prints a non-string field", () => {
    const record = { output: { bounded_paths: 3 } }
    expect(formatResponseText(record, "output")).toBe(formatAuditValue({ bounded_paths: 3 }))
  })

  test("returns an empty string when there is no record", () => {
    expect(formatResponseText(undefined, "response")).toBe("")
  })

  test("truncates an oversized plain-string field", () => {
    const record = { response: "x".repeat(30_000) }
    const result = formatResponseText(record, "response")
    expect(result.length).toBeLessThan(30_000)
    expect(result).toContain("truncated")
  })
})

describe("formatCallStats", () => {
  test("combines elapsed time and token counts into one compact line", () => {
    const record = { elapsed_seconds: 6.234, usage: { prompt_tokens: 900, completion_tokens: 120 } }
    expect(formatCallStats(record)).toBe("6.2s  ·  900 in / 120 out tokens")
  })

  test("notes a cache hit", () => {
    expect(formatCallStats({ from_cache: true })).toBe("cached")
  })

  test("returns an empty string when there is nothing to report", () => {
    expect(formatCallStats({})).toBe("")
    expect(formatCallStats(undefined)).toBe("")
  })
})

describe("formatFlatObject", () => {
  test("renders a flat object as key: value lines instead of braces and quotes", () => {
    expect(formatFlatObject({ address: "0x401920", max_depth: 6 })).toBe(
      "address: 0x401920\nmax_depth: 6",
    )
  })

  test("falls back to pretty JSON when a value is nested", () => {
    const value = { address: "0x401920", nested: { a: 1 } }
    expect(formatFlatObject(value)).toBe(formatAuditValue(value))
  })

  test("falls back to formatAuditValue for arrays and primitives", () => {
    expect(formatFlatObject([1, 2, 3])).toBe(formatAuditValue([1, 2, 3]))
    expect(formatFlatObject("hello")).toBe("hello")
  })
})
