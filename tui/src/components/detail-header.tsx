import { sanitizeDisplayText } from "./work-unit-list"
import { statusColor, theme } from "../theme"
import type { WorkUnitItem } from "./types"

export interface DetailHeaderProps {
  item?: WorkUnitItem
  compact?: boolean
}

export function DetailHeader(props: DetailHeaderProps) {
  return (
    <box
      height={props.compact ? 3 : 5}
      flexShrink={0}
      flexDirection="column"
      paddingLeft={1}
      border={["bottom"]}
      borderColor={theme.border}
    >
      <box flexDirection="row" gap={1}>
        <text selectable fg={props.item ? statusColor(props.item.status) : theme.text}>
          {props.item ? sanitizeDisplayText(props.item.name) : "Select a workflow step"}
        </text>
        <text selectable visible={props.item !== undefined} fg={theme.textMuted}>
          {props.item ? `·  ${props.item.status}` : ""}
        </text>
      </box>
      <text selectable visible={props.item !== undefined} fg={theme.textMuted}>
        {[props.item?.candidateId, props.item?.address].filter(Boolean).join("  ·  ")}
      </text>
      <text selectable visible={!props.compact && Boolean(props.item?.workflow)} fg={theme.accent}>
        {props.item?.workflow ?? ""}
      </text>
      <text
        selectable
        visible={!props.compact && Boolean(props.item?.activeOperations)}
        fg={theme.textMuted}
      >
        {props.item?.activeOperations ? `Now  ${props.item.activeOperations}` : ""}
      </text>
    </box>
  )
}
