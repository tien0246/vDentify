import { afterEach, expect, test } from "bun:test"
import { testRender } from "@opentui/solid"

import { OutputView } from "../src/components/output-view"

let destroy: (() => void) | undefined

afterEach(() => {
  destroy?.()
  destroy = undefined
})

test("renders a full VulnerabilityReport as formatted panels, not raw JSON", async () => {
  const setup = await testRender(
    () => (
      <OutputView
        output={[
          {
            path: "tui-result.json",
            value: {
              cve_id: "CVE-2024-1234",
              executive_summary: "A critical buffer overflow was confirmed in parse_record.",
              binary_info: "libfoo.so, x86_64",
              overall_risk_assessment: "High risk of remote code execution.",
              recommendations: ["Patch libfoo to 2.1.0"],
              findings: [
                {
                  function_name: "parse_record",
                  function_address: "0x401000",
                  vulnerability_type: "Buffer Overflow",
                  cwe_id: "CWE-787",
                  root_cause: "Missing length check before memcpy.",
                  patch_description: { what_changed: "Added bounds check", how_it_fixes: "Prevents overflow" },
                  severity: "critical",
                  cvss_estimate: 9.1,
                  exploitability: "Remotely exploitable via crafted input.",
                  attack_vectors: ["network"],
                  source_function: "recv_packet",
                  sink_function: "memcpy",
                  call_chain: ["recv_packet", "parse_record", "memcpy"],
                  confidence: 0.9,
                  feature_context: "packet parsing",
                  verified: true,
                },
              ],
            },
          },
        ]}
      />
    ),
    { width: 120, height: 60 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain("CVE-2024-1234")
  expect(frame).toContain("Executive Summary")
  expect(frame).toContain("parse_record")
  expect(frame).toContain("Buffer Overflow")
  expect(frame).toContain("CRITICAL")
  expect(frame).toContain("Root cause")
  expect(frame).toContain("Call chain")
  expect(frame).toContain("Patch description")
  expect(frame).not.toContain('{"cve_id"')
})

test("shows the confirmed/suspected count even when every finding is unverified", async () => {
  // Regression test: the summary line's visibility was gated on the
  // confirmed-only severity breakdown string, which is empty whenever
  // nothing is verified yet — hiding "0 confirmed · N suspected" entirely
  // and leaving the header panel looking blank above Executive Summary.
  const setup = await testRender(
    () => (
      <OutputView
        output={[
          {
            path: "tui-result.json",
            value: {
              executive_summary: "Preliminary findings, none confirmed yet.",
              findings: [
                {
                  function_name: "parse_record",
                  severity: "high",
                  verified: false,
                  call_chain: [],
                  attack_vectors: [],
                },
              ],
            },
          },
        ]}
      />
    ),
    { width: 120, height: 40 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain("0 confirmed")
  expect(frame).toContain("1 suspected")
})

test("extracts only the selected candidate's findings from the shared checkpoint wrapper", async () => {
  const setup = await testRender(
    () => (
      <OutputView
        output={[
          {
            path: "analysis-state.json",
            value: {
              assessments: {
                "candidate-a": { findings: [{ function_name: "fn_a", severity: "high", verified: false }] },
                "candidate-b": { findings: [{ function_name: "fn_b", severity: "low", verified: true }] },
              },
            },
          },
        ]}
        candidateId="candidate-a"
      />
    ),
    { width: 120, height: 40 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain("fn_a")
  expect(frame).not.toContain("fn_b")
})

test("renders the candidate's investigation conclusion as formatted panels, not raw JSON", async () => {
  // Matches a real investigation-state.json: entries keyed by contract digest
  // (not candidate id), each holding the LLM's own per-function analysis
  // before classification assigns a CWE/severity.
  const setup = await testRender(
    () => (
      <OutputView
        output={[
          {
            path: "investigation-state.json",
            value: {
              contract_digest: "abc",
              entries: {
                "a30dae9d17bfa42fbb451de919fd4a2ea0d1d61d8c12d8a13d15402b8f5a4bdf": {
                  candidate_id: "candidate-a",
                  analyses: [
                    {
                      function_name: "luaY_parser",
                      function_address: "0x22ef30",
                      change_description: "Adds explicit buffer-space management to luaY_parser.",
                      is_security_relevant: true,
                      reasoning: "Missing capacity check before a buffered cursor write.",
                      interesting_patterns: [
                        "Buffer cursor write without capacity check in before version",
                      ],
                      summary: "Confirms a bounds-check addition guarding the write.",
                    },
                  ],
                  weakness_hypotheses: [],
                  evidence_requests: [],
                },
              },
            },
          },
        ]}
        candidateId="candidate-a"
      />
    ),
    { width: 140, height: 40 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  const frame = setup.captureCharFrame()
  expect(frame).toContain("luaY_parser")
  expect(frame).toContain("SECURITY-RELEVANT")
  expect(frame).toContain("What changed")
  expect(frame).toContain("buffer-space management")
  expect(frame).toContain("Reasoning")
  expect(frame).toContain("Interesting patterns")
  expect(frame).toContain("Summary")
  expect(frame).not.toContain('"candidate_id"')
})

test("shows the empty message when there is no output artifact yet", async () => {
  const setup = await testRender(() => <OutputView output={[]} />, {
    width: 100,
    height: 20,
  })
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  expect(setup.captureCharFrame()).toContain("No validated output is ready.")
})
