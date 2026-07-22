import { For } from "solid-js"

import type { ReportView } from "../report"
import { theme } from "../theme"
import { FindingCard } from "./finding-card"

export interface ReportPanelProps {
  report: ReportView
}

function severityCounts(report: ReportView): string {
  const confirmed = report.findings.filter((finding) => finding.verified)
  const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  for (const finding of confirmed) counts[finding.severity] = (counts[finding.severity] ?? 0) + 1
  const parts = [
    counts.critical ? `${counts.critical} critical` : undefined,
    counts.high ? `${counts.high} high` : undefined,
    counts.medium ? `${counts.medium} medium` : undefined,
    counts.low || counts.info ? `${(counts.low ?? 0) + (counts.info ?? 0)} low` : undefined,
  ].filter(Boolean)
  return parts.join("  ·  ")
}

export function ReportPanel(props: ReportPanelProps) {
  const confirmed = () => props.report.findings.filter((finding) => finding.verified)
  const suspected = () => props.report.findings.filter((finding) => !finding.verified)
  const counts = () => severityCounts(props.report)
  const noFindings = () => props.report.findings.length === 0

  return (
    <box flexDirection="column" flexShrink={0}>
      <box flexDirection="column" flexShrink={0} marginBottom={1} border borderColor={theme.accent} padding={1}>
        <text visible={Boolean(props.report.cveId)} fg={theme.accent}>
          {props.report.cveId ?? ""}
        </text>
        <text visible={!noFindings()} fg={theme.textMuted}>
          {`${confirmed().length} confirmed  ·  ${suspected().length} suspected${
            counts().length > 0 ? `   (${counts()})` : ""
          }`}
        </text>
        <text visible={noFindings()} fg={theme.success}>
          {noFindings() ? "No vulnerabilities found." : ""}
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

      <For each={confirmed()}>
        {(finding, index) => <FindingCard index={index() + 1} finding={finding} />}
      </For>
      <For each={suspected()}>
        {(finding, index) => <FindingCard index={confirmed().length + index() + 1} finding={finding} />}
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
        visible={Boolean(props.report.cveCorrelation)}
        flexDirection="column"
        flexShrink={0}
        marginBottom={1}
        border
        borderColor={theme.info}
        padding={1}
      >
        <text fg={theme.info}>{props.report.cveCorrelation ? "CVE Correlation" : ""}</text>
        <text fg={theme.text}>{props.report.cveCorrelation ?? ""}</text>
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
