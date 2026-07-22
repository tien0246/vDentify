import type { ScrollBoxRenderable } from "@opentui/core"
import { createEffect, Index, Show, createSignal } from "solid-js"

import { theme } from "../theme"
import type { ErrorEntry } from "./types"

export interface ErrorViewProps {
  errors: readonly ErrorEntry[]
  registerJump?: (jump: () => void) => void
  onScrollState?: (offset: number, atBottom: boolean) => void
}

function metadata(error: ErrorEntry): string {
  return [
    error.timestamp,
    error.scope,
    error.candidate,
    error.stage,
    error.round && `R${error.round}`,
  ]
    .filter(Boolean)
    .join("  ·  ")
}

export function ErrorView(props: ErrorViewProps) {
  // Every optional line below is a plain <text visible={...}> with
  // conditional content, never a bare <Show> sibling — a bare <Show> that
  // renders nothing as one of several siblings under a <box> crashes this
  // renderer ("Orphan text error"), confirmed the same way as the LogView
  // fix. Most real error entries lack at least one of these optional
  // fields, so this was a real crash waiting to happen on the Issues tab.
  const [expandedId, setExpandedId] = createSignal<string | null>(null)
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
  // Content can grow/shrink after mount (new diagnostics arriving), which
  // needs its own re-check — createEffect handles that in the real app.
  createEffect(() => {
    props.errors.length
    queueMicrotask(reportScroll)
  })
  return (
    <scrollbox
      id="error-view"
      ref={(value) => {
        scrollbox = value
      }}
      flexGrow={1}
      scrollY
      viewportCulling
      onMouseScroll={reportScroll}
      onKeyDown={() => queueMicrotask(reportScroll)}
    >
      <Show
        when={props.errors.length > 0}
        fallback={<text fg={theme.textMuted}>No errors for this scope.</text>}
      >
        {/* Index, not For: props.errors is a fresh array on every incoming
         * diagnostic — see the matching comment in log-view.tsx for why
         * that made this tear down and recreate every rendered entry. */}
        <Index each={props.errors}>
          {(error) => {
            const meta = () => metadata(error())
            const categoryLine = () =>
              [error().failureCategory, error().checkpointPath].filter(Boolean).join("  ·  ")
            const hasStack = () => Boolean(error().stackTrace)
            const expanded = () => expandedId() === error().id
            return (
              <box flexDirection="column" flexShrink={0} marginBottom={1}>
                <text selectable fg={error().errorType === "warning" ? theme.warning : theme.error}>
                  {error().errorType ? `${error().errorType}: ` : ""}
                  {error().message}
                </text>
                <text selectable visible={meta().length > 0} fg={theme.textMuted}>
                  {meta()}
                </text>
                <text selectable visible={categoryLine().length > 0} fg={theme.textMuted}>
                  {categoryLine()}
                </text>
                <text
                  visible={hasStack()}
                  fg={theme.accent}
                  onMouseDown={() => setExpandedId(expanded() ? null : error().id)}
                >
                  {hasStack() ? (expanded() ? "Hide stack trace" : "Show stack trace") : ""}
                </text>
                <text selectable visible={hasStack() && expanded()} fg={theme.text}>
                  {hasStack() && expanded() ? error().stackTrace : ""}
                </text>
              </box>
            )
          }}
        </Index>
      </Show>
    </scrollbox>
  )
}
