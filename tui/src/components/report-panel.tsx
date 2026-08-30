import { For } from "solid-js"

import type { ReportView } from "../report"
import { theme } from "../theme"
import { FindingCard } from "./finding-card"

export interface ReportPanelProps {
  report: ReportView
}

export function ReportPanel(props: ReportPanelProps) {
  const supported = () => props.report.findings.filter((finding) => finding.analysisStatus === "supported")
  const unresolved = () => props.report.findings.filter((finding) => finding.analysisStatus === "unresolved")
  const noFindings = () => props.report.findings.length === 0
  const emptyMessage = () => {
    if (props.report.unresolvedHypotheses > 0) {
      return `No reportable vulnerabilities. ${props.report.unresolvedHypotheses} unresolved security hypothesis record(s) remain.`
    }
    if (props.report.analysisIncomplete) {
      return "No reportable vulnerabilities. Analysis gaps remain."
    }
    return "No vulnerabilities found."
  }

  return (
    <box flexDirection="column" flexShrink={0}>
      <box flexDirection="column" flexShrink={0} marginBottom={1} border borderColor={theme.accent} padding={1}>
        <text visible={!noFindings()} fg={theme.textMuted}>
          {`${supported().length} supported  ·  ${unresolved().length} unresolved`}
        </text>
        <text
          visible={noFindings()}
          fg={props.report.analysisIncomplete ? theme.warning : theme.success}
        >
          {noFindings() ? emptyMessage() : ""}
        </text>
      </box>

      <box
        visible={Boolean(props.report.executiveSummary)}
        flexDirection="column"
        flexShrink={0}
        marginBottom={1}
        border
        borderColor={theme.accent}
        padding={1}
      >
        <text fg={theme.accent}>{props.report.executiveSummary ? "Executive Summary" : ""}</text>
        <text fg={theme.text}>{props.report.executiveSummary ?? ""}</text>
      </box>

      <box
        visible={Boolean(props.report.binaryInfo)}
        flexDirection="column"
        flexShrink={0}
        marginBottom={1}
        border
        borderColor={theme.border}
        padding={1}
      >
        <text fg={theme.textMuted}>{props.report.binaryInfo ? "Binary Information" : ""}</text>
        <text fg={theme.text}>{props.report.binaryInfo ?? ""}</text>
      </box>

      <For each={props.report.findings}>
        {(finding, index) => <FindingCard index={index() + 1} finding={finding} />}
      </For>
      <box
        visible={Boolean(props.report.overallRiskAssessment)}
        flexDirection="column"
        flexShrink={0}
        marginBottom={1}
        border
        borderColor={theme.warning}
        padding={1}
      >
        <text fg={theme.warning}>{props.report.overallRiskAssessment ? "Overall Risk Assessment" : ""}</text>
        <text fg={theme.text}>{props.report.overallRiskAssessment ?? ""}</text>
      </box>

      <box
        visible={props.report.recommendations.length > 0}
        flexDirection="column"
        flexShrink={0}
        marginBottom={1}
        border
        borderColor={theme.success}
        padding={1}
      >
        <text fg={theme.success}>{props.report.recommendations.length > 0 ? "Recommendations" : ""}</text>
        <For each={props.report.recommendations}>
          {(recommendation, index) => (
            <text fg={theme.text}>{`${index() + 1}. ${recommendation}`}</text>
          )}
        </For>
      </box>
    </box>
  )
}
