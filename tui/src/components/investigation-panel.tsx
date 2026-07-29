import { Index } from "solid-js"

import type { InvestigationView } from "../report"
import { theme } from "../theme"
import { AnalysisCard } from "./analysis-card"

export interface InvestigationPanelProps {
  investigation: InvestigationView
}

export function InvestigationPanel(props: InvestigationPanelProps) {
  const dispositionLabel = () =>
    props.investigation.disposition === "security_relevant"
      ? "security-relevant"
      : props.investigation.disposition.replace("_", " ")

  return (
    <box flexDirection="column" flexShrink={0}>
      <box flexDirection="column" flexShrink={0} marginBottom={1} border borderColor={theme.accent} padding={1}>
        <text fg={theme.accent}>Investigation</text>
        <text fg={theme.textMuted}>
          {`${props.investigation.analyses.length} function${
            props.investigation.analyses.length === 1 ? "" : "s"
          } analyzed  ·  ${dispositionLabel()}`}
        </text>
      </box>
      {/* Index, not For: a fresh checkpoint write (each investigation round)
       * produces a whole new analyses array — see the matching comment in
       * log-view.tsx for why that made this tear down and recreate every
       * rendered card. */}
      <Index each={props.investigation.analyses}>
        {(entry, index) => <AnalysisCard index={index + 1} entry={entry()} />}
      </Index>
    </box>
  )
}
