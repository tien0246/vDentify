import { For } from "solid-js"

import type { InvestigationView } from "../report"
import { theme } from "../theme"
import { AnalysisCard } from "./analysis-card"

export interface InvestigationPanelProps {
  investigation: InvestigationView
}

export function InvestigationPanel(props: InvestigationPanelProps) {
  const relevantCount = () =>
    props.investigation.analyses.filter((entry) => entry.isSecurityRelevant).length

  return (
    <box flexDirection="column" flexShrink={0}>
      <box flexDirection="column" flexShrink={0} marginBottom={1} border borderColor={theme.accent} padding={1}>
        <text fg={theme.accent}>Investigation</text>
        <text fg={theme.textMuted}>
          {`${props.investigation.analyses.length} function${
            props.investigation.analyses.length === 1 ? "" : "s"
          } analyzed  ·  ${relevantCount()} security-relevant`}
        </text>
      </box>
      <For each={props.investigation.analyses}>
        {(entry, index) => <AnalysisCard index={index() + 1} entry={entry} />}
      </For>
    </box>
  )
}
