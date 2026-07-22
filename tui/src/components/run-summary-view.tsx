import { Index } from "solid-js"

import type { LlmUsageSummary, RunStatus } from "../state"
import { statusColor, theme } from "../theme"
import type { GanttRow } from "./types"

export interface RunSummaryViewProps {
  status: RunStatus
  phase: string
  elapsedSeconds: number
  candidateTotal: number
  candidateCompleted: number
  activeCandidates: number
  activeOperations: number
  issueCount: number
  liveLlmCalls: number
  liveToolCalls: number
  model: string | null
  baseUrl: string | null
  liveInputTokens: number
  liveOutputTokens: number
  liveCachedTokens: number
  qualityScore: number | null
  findingCount: number | null
  llmUsage: LlmUsageSummary | null
  ganttRows: readonly GanttRow[]
}

function formatDuration(seconds: number): string {
  // Whole seconds only — a decimal (e.g. "14m 50.5s") reads as false
  // precision here, since this only ever ticks once per second anyway.
  const rounded = Math.max(0, Math.floor(seconds))
  const mins = Math.floor(rounded / 60)
  const secs = rounded % 60
  return mins > 0 ? `${mins}m ${secs.toString().padStart(2, "0")}s` : `${secs}s`
}

function cacheSuffix(usage: LlmUsageSummary): string {
  if (usage.promptTokens <= 0 || usage.cachedPromptTokens <= 0) return ""
  return `  (${Math.round((usage.cachedPromptTokens / usage.promptTokens) * 100)}% cached)`
}

function liveCacheSuffix(inputTokens: number, cachedTokens: number): string {
  if (inputTokens <= 0 || cachedTokens <= 0) return ""
  return `  (${Math.round((cachedTokens / inputTokens) * 100)}% cached)`
}

function row(label: string, value: string): { label: string; value: string } {
  return { label, value }
}

const GANTT_LABEL_WIDTH = 14
const GANTT_BAR_WIDTH = 20

function truncateLabel(label: string, width: number): string {
  if (label.length <= width) return label.padEnd(width)
  return `${label.slice(0, Math.max(0, width - 1))}…`
}

/** A row's bar spans from its own start offset to start+duration, scaled
 * against the run's total elapsed time so far — the row itself may still be
 * running past `totalSeconds` (the max() below covers that), in which case
 * its bar reaches all the way to the right edge. */
function ganttBar(row: GanttRow, totalSeconds: number): string {
  const total = Math.max(totalSeconds, row.startOffsetSeconds + row.durationSeconds, 1)
  const startCol = Math.min(
    GANTT_BAR_WIDTH - 1,
    Math.floor((row.startOffsetSeconds / total) * GANTT_BAR_WIDTH),
  )
  const rawWidth = Math.max(1, Math.round((row.durationSeconds / total) * GANTT_BAR_WIDTH))
  const barWidth = Math.min(GANTT_BAR_WIDTH - startCol, rawWidth)
  const trailing = GANTT_BAR_WIDTH - startCol - barWidth
  return " ".repeat(startCol) + "█".repeat(barWidth) + " ".repeat(trailing)
}

export function RunSummaryView(props: RunSummaryViewProps) {
  const progressRows = () => [
    row("Status", props.phase),
    row("Time elapsed", formatDuration(props.elapsedSeconds)),
    row(
      "Candidates",
      `${props.candidateCompleted}/${props.candidateTotal}  ·  ${props.activeCandidates} active`,
    ),
    row("Active LLM/tool calls", String(props.activeOperations)),
    row("Issues", String(props.issueCount)),
  ]
  const callRows = () => [
    row("LLM calls", props.liveLlmCalls.toLocaleString()),
    row("Tool calls", props.liveToolCalls.toLocaleString()),
    row(
      "Input tokens",
      `${props.liveInputTokens.toLocaleString()}${liveCacheSuffix(props.liveInputTokens, props.liveCachedTokens)}`,
    ),
    row("Output tokens", props.liveOutputTokens.toLocaleString()),
  ]
  const hasConfig = () => props.model !== null || props.baseUrl !== null
  const configRows = () => {
    const list: Array<{ label: string; value: string }> = []
    if (props.model !== null) list.push(row("Model", props.model))
    if (props.baseUrl !== null) list.push(row("Base URL", props.baseUrl))
    return list
  }
  const hasFinalMetrics = () =>
    props.qualityScore !== null || props.findingCount !== null || props.llmUsage !== null
  const finalMetricRows = () => {
    const list: Array<{ label: string; value: string }> = []
    if (props.qualityScore !== null) {
      list.push(row("Quality score", `${Math.round(props.qualityScore * 100)}%`))
    }
    if (props.findingCount !== null) list.push(row("Findings", String(props.findingCount)))
    const usage = props.llmUsage
    if (usage && usage.calls > 0) {
      list.push(row("LLM calls (final)", usage.calls.toLocaleString()))
      list.push(row("Prompt tokens", `${usage.promptTokens.toLocaleString()}${cacheSuffix(usage)}`))
      list.push(row("Completion tokens", usage.completionTokens.toLocaleString()))
      if (usage.reasoningTokens > 0) {
        list.push(row("Reasoning tokens", usage.reasoningTokens.toLocaleString()))
      }
      list.push(row("Total tokens", usage.totalTokens.toLocaleString()))
    }
    return list
  }

  return (
    <scrollbox id="summary-view" flexGrow={1} scrollY viewportCulling>
      <box
        flexDirection="column"
        flexShrink={0}
        marginBottom={1}
        border
        borderColor={statusColor(props.status)}
        padding={1}
      >
        <text fg={statusColor(props.status)}>Run Progress</text>
        <Index each={progressRows()}>
          {(item) => (
            <box flexDirection="row" justifyContent="space-between">
              <text fg={theme.textMuted}>{item().label}</text>
              <text fg={theme.text}>{item().value}</text>
            </box>
          )}
        </Index>
      </box>

      <box
        visible={props.ganttRows.length > 0}
        flexDirection="column"
        flexShrink={0}
        marginBottom={1}
        border
        borderColor={theme.info}
        padding={1}
      >
        <text fg={theme.info}>{props.ganttRows.length > 0 ? "Workflow Timeline" : ""}</text>
        {/* Index, not For: ganttRows is rebuilt from scratch every second (it
         * ticks with the live elapsed clock), a brand new array of brand new
         * row objects each time. For diffs by object identity, so a fresh
         * array every tick made it tear down and recreate every row's native
         * renderables — several per row, every second, for as long as the
         * run lasted, with nothing to reuse. Index keys by position instead
         * of identity, so it reuses each row's existing nodes and only
         * updates their text/color bindings in place. */}
        <Index each={props.ganttRows}>
          {(item) => (
            <box flexDirection="row" gap={1}>
              <text fg={theme.textMuted}>{truncateLabel(item().label, GANTT_LABEL_WIDTH)}</text>
              <text fg={theme.textMuted}>{"["}</text>
              <text fg={statusColor(item().status)}>{ganttBar(item(), props.elapsedSeconds)}</text>
              <text fg={theme.textMuted}>{"]"}</text>
              <text fg={theme.text}>{formatDuration(item().durationSeconds)}</text>
            </box>
          )}
        </Index>
      </box>

      <box
        visible={hasConfig()}
        flexDirection="column"
        flexShrink={0}
        marginBottom={1}
        border
        borderColor={theme.accent}
        padding={1}
      >
        <text fg={theme.accent}>{hasConfig() ? "LLM Configuration" : ""}</text>
        <Index each={hasConfig() ? configRows() : []}>
          {(item) => (
            <box flexDirection="row" justifyContent="space-between">
              <text fg={theme.textMuted}>{item().label}</text>
              <text fg={theme.text}>{item().value}</text>
            </box>
          )}
        </Index>
      </box>

      <box flexDirection="column" flexShrink={0} marginBottom={1} border borderColor={theme.info} padding={1}>
        <text fg={theme.info}>{"LLM / Tool Calls"}</text>
        <Index each={callRows()}>
          {(item) => (
            <box flexDirection="row" justifyContent="space-between">
              <text fg={theme.textMuted}>{item().label}</text>
              <text fg={theme.text}>{item().value}</text>
            </box>
          )}
        </Index>
      </box>

      <box
        visible={hasFinalMetrics()}
        flexDirection="column"
        flexShrink={0}
        marginBottom={1}
        border
        borderColor={theme.accent}
        padding={1}
      >
        <text fg={theme.accent}>{hasFinalMetrics() ? "Final Report Metrics" : ""}</text>
        <Index each={hasFinalMetrics() ? finalMetricRows() : []}>
          {(item) => (
            <box flexDirection="row" justifyContent="space-between">
              <text fg={theme.textMuted}>{item().label}</text>
              <text fg={theme.text}>{item().value}</text>
            </box>
          )}
        </Index>
      </box>
      <text visible={!hasFinalMetrics()} fg={theme.textMuted}>
        {!hasFinalMetrics() ? "Final report metrics appear here once analysis completes." : ""}
      </text>
    </scrollbox>
  )
}
