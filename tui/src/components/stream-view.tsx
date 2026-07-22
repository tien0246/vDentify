import type { ScrollBoxRenderable } from "@opentui/core"
import { createEffect, Index } from "solid-js"

import {
  formatCallStats,
  formatFlatObject,
  formatResponseText,
  type AuditPair,
} from "../audit"
import { statusColor, theme } from "../theme"

export interface StreamEntry {
  id: string
  kind: string
  name: string
  status: string
  pair?: AuditPair
}

export interface StreamViewProps {
  entries: readonly StreamEntry[]
  /** Highlight this entry — set when the user clicks the matching row in
   * Activity to jump straight to its full request/response. */
  focusedId?: string
  registerJump?: (jump: () => void) => void
  /** Called once with a function that scrolls a specific entry into view.
   * Invoked imperatively by the caller right after setting focusedId,
   * matching the `registerJump` pattern above — a createEffect watching
   * `focusedId` reactively is not reliably observed by the synchronous
   * `bun:test` render harness (same class of issue as the keyboard/mouse
   * registration fixes elsewhere in this codebase), so the scroll is
   * triggered directly instead. */
  registerFocusJump?: (jump: (id: string) => void) => void
  onScrollState?: (offset: number, atBottom: boolean) => void
}

// LLM prompts repeat most of the system/context prompt on every single call,
// several times over per candidate round — a wall of duplicated text with
// far more noise than signal. The tool arguments are typically short and
// stay useful, so only the LLM side of "request" is dropped here.
function requestLabel(): string {
  return "Arguments"
}

function requestText(kind: string, request: Record<string, unknown> | undefined): string {
  if (!request || kind === "llm") return ""
  return formatFlatObject(request.arguments)
}

function responseLabel(kind: string): string {
  return kind === "llm" ? "Response" : "Output"
}

function responseText(kind: string, response: Record<string, unknown> | undefined): string {
  if (!response) return ""
  if (kind === "llm") return formatResponseText(response, "response")
  return formatFlatObject(response.output)
}

export function StreamView(props: StreamViewProps) {
  let scrollbox: ScrollBoxRenderable | undefined
  const reportScroll = () => {
    if (!scrollbox) return
    const maximum = Math.max(0, scrollbox.scrollHeight - scrollbox.viewport.height)
    props.onScrollState?.(scrollbox.scrollTop, scrollbox.scrollTop >= maximum - 1)
  }

  props.registerJump?.(() => {
    if (!scrollbox) return
    scrollbox.scrollTo(Math.max(0, scrollbox.scrollHeight - scrollbox.viewport.height))
    reportScroll()
  })

  props.registerFocusJump?.((id) => {
    // scrollChildIntoView computes the offset from the child's actual layout
    // position within the scrollable content itself, unlike a hand-rolled
    // `target.y` read (which is relative to the current scroll position, so
    // jumping from anywhere but the very top landed on the wrong offset).
    scrollbox?.scrollChildIntoView(id)
    reportScroll()
  })

  // Content can grow/shrink after mount (new entries arriving), which
  // needs its own re-check — createEffect handles that in the real app.
  createEffect(() => {
    props.entries.length
    queueMicrotask(reportScroll)
  })

  return (
    <scrollbox
      id="stream-view"
      ref={(value) => {
        scrollbox = value
      }}
      flexGrow={1}
      scrollY
      viewportCulling
      onMouseScroll={reportScroll}
      onKeyDown={() => queueMicrotask(reportScroll)}
    >
      <text visible={props.entries.length === 0} fg={theme.textMuted}>
        {props.entries.length === 0 ? "No LLM or tool call recorded yet for this selection." : ""}
      </text>
      {/* Index, not For: props.entries is a fresh array on every incoming
       * LLM/tool call event — see the matching comment in log-view.tsx for
       * why that made this tear down and recreate every rendered entry. */}
      <Index each={props.entries}>
        {(entry) => {
          const request = () => requestText(entry().kind, entry().pair?.request)
          const response = () => responseText(entry().kind, entry().pair?.response)
          const stats = () => formatCallStats(entry().pair?.response)
          const error = () => formatResponseText(entry().pair?.error, "error")
          const isFocused = () => entry().id === props.focusedId
          return (
            <box
              id={entry().id}
              flexDirection="column"
              flexShrink={0}
              paddingBottom={1}
              marginBottom={1}
              border={["bottom"]}
              borderColor={isFocused() ? theme.accent : theme.border}
              backgroundColor={isFocused() ? theme.selection : "transparent"}
            >
              <text fg={statusColor(entry().status)}>
                {`${entry().kind.toUpperCase()}  ·  ${entry().name}  ·  ${entry().status}`}
              </text>
              <text visible={request().length > 0} fg={theme.accent}>
                {request().length > 0 ? requestLabel() : ""}
              </text>
              <text selectable visible={request().length > 0} fg={theme.text}>
                {request()}
              </text>
              <text visible={response().length > 0} fg={theme.info}>
                {response().length > 0 ? responseLabel(entry().kind) : ""}
              </text>
              <text selectable visible={response().length > 0} fg={theme.text}>
                {response()}
              </text>
              <text visible={stats().length > 0} fg={theme.disabled}>
                {stats()}
              </text>
              <text visible={error().length > 0} fg={theme.error}>
                {error().length > 0 ? "Error" : ""}
              </text>
              <text selectable visible={error().length > 0} fg={theme.error}>
                {error()}
              </text>
            </box>
          )
        }}
      </Index>
    </scrollbox>
  )
}
