import { isRunningStatus, statusColor, statusMark, theme, useSpinnerFrame } from "../theme"

export interface RunHeaderProps {
  status: string
  phase: string
  completed: number
  total: number
  elapsedSeconds: number
  compact?: boolean
  activeOperations?: number
  issueCount?: number
}

function duration(seconds: number): string {
  const rounded = Math.max(0, Math.floor(seconds))
  const minutes = Math.floor(rounded / 60)
  const remainder = rounded % 60
  return minutes > 0 ? `${minutes}m ${remainder.toString().padStart(2, "0")}s` : `${remainder}s`
}

export function RunHeader(props: RunHeaderProps) {
  const spinner = useSpinnerFrame()
  const dot = () => (isRunningStatus(props.status) ? spinner() : statusMark(props.status))
  const dotColor = () => statusColor(props.status)
  const runSummary = () => {
    const agents = props.activeOperations ?? 0
    const issues = props.issueCount ?? 0
    return `${agents} active LLM/tool call${agents === 1 ? "" : "s"}  ·  ` +
      `${props.completed}/${props.total} candidates  ·  ` +
      `${issues} issues  ·  ${duration(props.elapsedSeconds)}`
  }
  return (
    <box
      height={props.compact ? 1 : 2}
      flexShrink={0}
      flexDirection="column"
      backgroundColor={theme.surface}
      paddingLeft={1}
      paddingRight={1}
    >
      <box flexDirection="row" gap={1}>
        <text selectable fg={dotColor()}>{dot()}</text>
        <text selectable fg={dotColor()}>{props.status.toUpperCase()}</text>
        <text selectable fg={theme.textMuted}>{props.phase}</text>
      </box>
      <text selectable visible={!props.compact} fg={theme.textMuted}>
        {runSummary()}
      </text>
    </box>
  )
}
