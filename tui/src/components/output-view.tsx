import type { ScrollBoxRenderable } from "@opentui/core"
import { createEffect, Index, Show } from "solid-js"

import { detectInvestigation, detectReport, type InvestigationView, type ReportView } from "../report"
import { theme } from "../theme"
import { InvestigationPanel } from "./investigation-panel"
import { ReportPanel } from "./report-panel"
import { StructuredView } from "./structured-view"
import type { ArtifactValue } from "./types"

export interface OutputViewProps {
  output: readonly ArtifactValue[]
  candidateId?: string | null
  registerJump?: (jump: () => void) => void
  onScrollState?: (offset: number, atBottom: boolean) => void
}

export function OutputView(props: OutputViewProps) {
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
  // Content can grow/shrink after mount (new artifacts arriving), which
  // needs its own re-check — createEffect handles that in the real app.
  createEffect(() => {
    props.output.length
    queueMicrotask(reportScroll)
  })
  const empty = () => props.output.length === 0

  return (
    <scrollbox
      id="output-view"
      ref={(value) => {
        scrollbox = value
      }}
      flexGrow={1}
      scrollY
      viewportCulling
      onMouseScroll={reportScroll}
      onKeyDown={() => queueMicrotask(reportScroll)}
    >
      <text visible={empty()} fg={theme.textMuted}>
        {empty() ? "No validated output is ready." : ""}
      </text>
      {/* Index, not For: props.output is a fresh array whenever a new
       * artifact arrives — see the matching comment in log-view.tsx for why
       * that made this tear down and recreate every rendered artifact. */}
      <Index each={props.output}>
        {(artifact) => {
          const report = () => detectReport(artifact().value, props.candidateId)
          const investigation = () =>
            report() ? null : detectInvestigation(artifact().value, props.candidateId)
          return (
            <box flexDirection="column" flexShrink={0}>
              <text visible={Boolean(artifact().error)} fg={theme.error}>
                {artifact().error ?? ""}
              </text>
              <Show
                when={report()}
                fallback={
                  <Show
                    when={investigation()}
                    fallback={
                      <StructuredView
                        id={artifact().path}
                        value={artifact().value}
                        emptyMessage="No validated output is ready."
                      />
                    }
                  >
                    {(value: () => InvestigationView) => (
                      <InvestigationPanel investigation={value()} />
                    )}
                  </Show>
                }
              >
                {(value: () => ReportView) => <ReportPanel report={value()} />}
              </Show>
            </box>
          )
        }}
      </Index>
    </scrollbox>
  )
}
