import { describe, expect, test } from "bun:test"

import { detectInvestigation, detectReport } from "../src/report"

describe("detectReport", () => {
  test("normalizes a full VulnerabilityReport artifact", () => {
    const report = detectReport({
      cve_id: "CVE-2024-1234",
      executive_summary: "One critical buffer overflow was confirmed.",
      binary_info: "libfoo.so, x86_64",
      overall_risk_assessment: "High risk of remote code execution.",
      cve_correlation: "Matches known CVE-2024-1234 advisory.",
      recommendations: ["Patch libfoo to 2.1.0", "Add bounds checks"],
      analysis_quality: { score: 0.82, acceptance_threshold: 0.6, meets_threshold: true },
      findings: [
        {
          function_name: "parse_record",
          function_address: "0x401000",
          vulnerability_type: "Buffer Overflow",
          cwe_id: "CWE-787",
          cve_id: "CVE-2024-1234",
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
    })
    expect(report).not.toBeNull()
    expect(report!.cveId).toBe("CVE-2024-1234")
    expect(report!.executiveSummary).toContain("critical buffer overflow")
    expect(report!.recommendations).toEqual(["Patch libfoo to 2.1.0", "Add bounds checks"])
    expect(report!.qualityScore).toBe(0.82)
    expect(report!.findings).toHaveLength(1)
    const finding = report!.findings[0]!
    expect(finding.severity).toBe("critical")
    expect(finding.verified).toBe(true)
    expect(finding.functionName).toBe("parse_record")
    expect(finding.cweId).toBe("CWE-787")
    expect(finding.cvssEstimate).toBe(9.1)
    expect(finding.callChain).toEqual(["recv_packet", "parse_record", "memcpy"])
    expect(finding.patchDescription).toEqual({
      whatChanged: "Added bounds check",
      howItFixes: "Prevents overflow",
    })
  })

  test("extracts only the selected candidate's findings from the checkpoint wrapper", () => {
    const wrapper = {
      contract_digest: "abc",
      evidence_digest: "def",
      states: {},
      assessments: {
        "candidate-a": {
          candidate_id: "candidate-a",
          analyses: [],
          findings: [
            {
              function_name: "candidate_a_fn",
              severity: "high",
              verified: false,
              call_chain: [],
              attack_vectors: [],
            },
          ],
          evidence_requests: [],
        },
        "candidate-b": {
          candidate_id: "candidate-b",
          analyses: [],
          findings: [
            { function_name: "candidate_b_fn", severity: "low", verified: true, call_chain: [], attack_vectors: [] },
          ],
          evidence_requests: [],
        },
      },
    }
    const report = detectReport(wrapper, "candidate-a")
    expect(report).not.toBeNull()
    expect(report!.findings).toHaveLength(1)
    expect(report!.findings[0]!.functionName).toBe("candidate_a_fn")
    expect(report!.findings[0]!.severity).toBe("high")
  })

  test("returns null when the wrapper has no assessment for the selected candidate", () => {
    const wrapper = { assessments: { "candidate-a": { findings: [] } } }
    expect(detectReport(wrapper, "candidate-missing")).toBeNull()
  })

  test("returns null when no candidateId is given for a checkpoint wrapper", () => {
    const wrapper = { assessments: { "candidate-a": { findings: [] } } }
    expect(detectReport(wrapper)).toBeNull()
  })

  test("returns null for arbitrary JSON that isn't report-shaped", () => {
    expect(detectReport({ hello: "world" })).toBeNull()
    expect(detectReport(["a", "b"])).toBeNull()
    expect(detectReport(null)).toBeNull()
    expect(detectReport(undefined)).toBeNull()
  })

  test("defaults an unrecognized severity to info", () => {
    const report = detectReport({
      executive_summary: "x",
      findings: [{ function_name: "f", severity: "unknown-thing", call_chain: [], attack_vectors: [] }],
    })
    expect(report!.findings[0]!.severity).toBe("info")
  })
})

describe("detectInvestigation", () => {
  test("finds the current candidate's analyses inside the digest-keyed wrapper", () => {
    const wrapper = {
      contract_digest: "abc",
      entries: {
        "a30dae9d17bfa42fbb451de919fd4a2ea0d1d61d8c12d8a13d15402b8f5a4bdf": {
          candidate_id: "candidate-a",
          analyses: [
            {
              function_name: "luaY_parser",
              function_address: "0x22ef30",
              change_description: "Adds explicit buffer-space management.",
              is_security_relevant: true,
              reasoning: "Missing capacity check before a buffered write.",
              needs_more_context: false,
              additional_functions_needed: [],
              data_flow_paths: [],
              callers_explored: ["f_parser"],
              callees_explored: [],
              max_caller_depth: 1,
              max_callee_depth: 2,
              interesting_patterns: ["Buffer cursor write without capacity check"],
              summary: "Confirms a bounds-check addition guarding the write.",
            },
          ],
          weakness_hypotheses: [],
          evidence_requests: [],
        },
        "other-digest-key": {
          candidate_id: "candidate-b",
          analyses: [{ function_name: "other_fn", is_security_relevant: false }],
          weakness_hypotheses: [],
          evidence_requests: [],
        },
      },
    }
    const investigation = detectInvestigation(wrapper, "candidate-a")
    expect(investigation).not.toBeNull()
    expect(investigation!.analyses).toHaveLength(1)
    const entry = investigation!.analyses[0]!
    expect(entry.functionName).toBe("luaY_parser")
    expect(entry.functionAddress).toBe("0x22ef30")
    expect(entry.isSecurityRelevant).toBe(true)
    expect(entry.changeDescription).toContain("buffer-space management")
    expect(entry.interestingPatterns).toEqual(["Buffer cursor write without capacity check"])
  })

  test("returns null when no candidateId is given", () => {
    const wrapper = { entries: { k: { candidate_id: "candidate-a", analyses: [{ function_name: "f" }] } } }
    expect(detectInvestigation(wrapper)).toBeNull()
  })

  test("returns null when the candidate has no investigation entry yet", () => {
    const wrapper = { entries: { k: { candidate_id: "candidate-a", analyses: [{ function_name: "f" }] } } }
    expect(detectInvestigation(wrapper, "candidate-missing")).toBeNull()
  })

  test("returns null for arbitrary JSON that isn't investigation-shaped", () => {
    expect(detectInvestigation({ hello: "world" }, "candidate-a")).toBeNull()
    expect(detectInvestigation(null, "candidate-a")).toBeNull()
  })
})
