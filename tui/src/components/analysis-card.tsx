import { Index } from "solid-js"

import type { AnalysisEntryView } from "../report"
import { theme } from "../theme"

export interface AnalysisCardProps {
  index: number
  entry: AnalysisEntryView
}

function identityLine(entry: AnalysisEntryView): string {
  return [entry.functionAddress].filter(Boolean).join("  ·  ")
}

export function AnalysisCard(props: AnalysisCardProps) {
  const color = () => (props.entry.isSecurityRelevant ? theme.warning : theme.textMuted)
  const identity = () => identityLine(props.entry)
  const hasChange = () => Boolean(props.entry.changeDescription)
  const hasReasoning = () => Boolean(props.entry.reasoning)
  const hasSummary = () => Boolean(props.entry.summary)

  return (
    <box flexDirection="column" flexShrink={0} marginBottom={1} border borderColor={color()} padding={1}>
      <box flexDirection="row" justifyContent="space-between">
        <text fg={color()}>{`#${props.index}  ${props.entry.functionName}`}</text>
        <text fg={color()}>
          {props.entry.isSecurityRelevant ? "SECURITY-RELEVANT" : "not security-relevant"}
        </text>
      </box>
      <text visible={identity().length > 0} fg={theme.textMuted}>
        {identity()}
      </text>

      <text visible={hasChange()} fg={theme.accent}>
        {hasChange() ? "What changed" : ""}
      </text>
      <text visible={hasChange()} fg={theme.text}>
        {props.entry.changeDescription ?? ""}
      </text>

      <text visible={hasReasoning()} fg={theme.accent}>
        {hasReasoning() ? "Reasoning" : ""}
      </text>
      <text visible={hasReasoning()} fg={theme.text}>
        {props.entry.reasoning ?? ""}
      </text>

      <text visible={props.entry.interestingPatterns.length > 0} fg={theme.accent}>
        {props.entry.interestingPatterns.length > 0 ? "Interesting patterns" : ""}
      </text>
      <Index each={props.entry.interestingPatterns}>
        {(pattern) => <text fg={theme.info}>{`•  ${pattern()}`}</text>}
      </Index>

      <text visible={hasSummary()} fg={theme.accent}>
        {hasSummary() ? "Summary" : ""}
      </text>
      <text visible={hasSummary()} fg={theme.text}>
        {props.entry.summary ?? ""}
      </text>
    </box>
  )
}
