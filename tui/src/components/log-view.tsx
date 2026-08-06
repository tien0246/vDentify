import type { ScrollBoxRenderable } from "@opentui/core"
import { Index, Show, createEffect } from "solid-js"

import { isRunningStatus, statusColor, theme, useSpinnerFrame } from "../theme"
import type { LogEntry } from "./types"

export interface LogViewProps {
  scopeKey?: string
  entries: readonly LogEntry[]
  focused: boolean
  restoreOffset?: number
  onScrollState?: (offset: number, atBottom: boolean) => void
  registerJump?: (jump: () => void) => void
  /** Jump to this entry's full request/response on the Full Log tab. */
  onOpenInFullLog?: (id: string) => void
}

function elapsed(entry: LogEntry): string {
  return entry.elapsedSeconds === undefined ? "" : `  ${entry.elapsedSeconds.toFixed(1)}s`
}

function operationMark(status: string): string {
  if (status === "completed") return "✓"
  if (status === "failed") return "×"
  return "●"
}

function kindColor(kind: string): string {
  const normalized = kind.toLowerCase()
  if (normalized === "llm") return theme.accent
  if (normalized === "tool") return theme.info
  return theme.textMuted
}

const _BOILERPLATE_MESSAGE = /^(llm|tool) call (completed|failed|started)$/i

/** Most operation messages just restate the name already on the header
 * line ("tool get_pseudocode completed" + message "get_pseudocode") or a
 * generic boilerplate phrase ("LLM call completed") — real information,
 * not filler, is what belongs on a second line. */
function isRedundantMessage(entry: LogEntry): boolean {
  const message = (entry.message ?? "").trim()
  if (!message) return true
  if (message.toLowerCase() === entry.name.trim().toLowerCase()) return true
  return _BOILERPLATE_MESSAGE.test(message)
}

export function LogView(props: LogViewProps) {
  let scrollbox: ScrollBoxRenderable | undefined
  let following = true
  const spinner = useSpinnerFrame()

  const reportScroll = () => {
    if (!scrollbox) return
    const maximum = Math.max(0, scrollbox.scrollHeight - scrollbox.viewport.height)
    following = scrollbox.scrollTop >= maximum - 1
    props.onScrollState?.(scrollbox.scrollTop, following)
  }
  const jump = () => {
    if (!scrollbox) return
    const maximum = Math.max(0, scrollbox.scrollHeight - scrollbox.viewport.height)
    scrollbox.scrollTo(maximum)
    reportScroll()
  }

  props.registerJump?.(jump)
  // Restore a remembered offset once per scope, and never again for that
  // scope. `restoreOffset` is fed by the same `onScrollState` this view calls
  // on every wheel notch, so an effect that simply reacted to it re-entered
  // on the user's own scrolling: each notch wrote the new offset to the
  // store, which changed `restoreOffset`, which scrolled the box back to
  // where it already was and re-reported it — a forced re-scroll, a relayout
  // and a second store write for every single notch, all of it fighting the
  // gesture in progress.
  let restoredScopeKey: string | undefined
  let hasRestored = false
  createEffect(() => {
    const scopeKey = props.scopeKey
    const offset = props.restoreOffset
    if (hasRestored && scopeKey === restoredScopeKey) return
    hasRestored = true
    restoredScopeKey = scopeKey
    queueMicrotask(() => {
      if (!scrollbox) return
      if (offset === undefined) jump()
      else scrollbox.scrollTo(offset)
      reportScroll()
    })
  })
  createEffect(() => {
    props.entries.length
    queueMicrotask(() => {
      if (following) jump()
    })
  })

  return (
    <scrollbox
      id="log-view"
      ref={(value) => {
        scrollbox = value
        value.verticalScrollBar.visible = false
        value.horizontalScrollBar.visible = false
      }}
      flexGrow={1}
      focused={props.focused}
      scrollY
      viewportCulling
      onMouseScroll={reportScroll}
      onKeyDown={() => queueMicrotask(reportScroll)}
    >
      <Show
        when={props.entries.length > 0}
        fallback={<text fg={theme.textMuted}>No log events.</text>}
      >
        {/* Index, not For: props.entries is a fresh array on essentially
         * every event during an active run (a new operation started/
         * progressed/completed). For diffs by object identity, so it tore
         * down and recreated every rendered row each time — the dominant
         * cause of the whole UI progressively lagging and eventually
         * freezing, since Activity is the most frequently-updating tab of
         * all. Index reuses each row's existing nodes by position instead. */}
        <Index each={props.entries}>
          {(entry) => {
            const isLog = () => entry().kind === "LOG"
            const hasDetail = () => !isLog() && !isRedundantMessage(entry())
            return (
              <box flexDirection="column" flexShrink={0}>
                <text selectable visible={isLog()} height={isLog() ? 1 : 0} fg={theme.textMuted}>
                  {isLog() ? `${entry().timestamp}  · ${entry().message ?? entry().name}` : ""}
                </text>
                <box
                  flexDirection="row"
                  gap={1}
                  visible={!isLog()}
                  height={!isLog() ? 1 : 0}
                  onMouseDown={() => {
                    if (!isLog()) props.onOpenInFullLog?.(entry().id)
                  }}
                >
                  <text selectable fg={statusColor(entry().status)}>
                    {isRunningStatus(entry().status) ? spinner() : operationMark(entry().status)}
                  </text>
                  <text selectable fg={theme.disabled}>{entry().timestamp}</text>
                  <text selectable fg={kindColor(entry().kind)}>{entry().kind.toLowerCase()}</text>
                  <text selectable fg={theme.text}>{entry().name}</text>
                  <text selectable fg={theme.textMuted}>{`${entry().status}${elapsed(entry())}`}</text>
                </box>
                <text selectable visible={hasDetail()} height={hasDetail() ? 1 : 0} fg={theme.textMuted}>
                  {hasDetail() ? `          ${entry().message}` : ""}
                </text>
              </box>
            )
          }}
        </Index>
      </Show>
    </scrollbox>
  )
}
