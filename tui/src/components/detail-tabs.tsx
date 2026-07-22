import type { KeyEvent } from "@opentui/core"
import { useRenderer } from "@opentui/solid"
import { For, onCleanup } from "solid-js"

import { theme } from "../theme"
import type { DetailTab } from "./types"

const tabs: DetailTab[] = ["Activity", "Full Log", "Result", "Issues", "Summary"]
const TAB_WIDTH = 14

export interface DetailTabsProps {
  value: DetailTab
  focused: boolean
  issueCount?: number
  onChange: (tab: DetailTab) => void
}

function labelFor(tab: DetailTab, issueCount?: number): string {
  return tab === "Issues" && issueCount ? `Issues ${issueCount}` : tab
}

export function DetailTabs(props: DetailTabsProps) {
  // The built-in <tab_select> renderable never wires up mouse handling (only
  // handleKeyPress), so clicking a tab silently does nothing — confirmed the
  // same way the old sidebar <select> was found to be mouse-dead. This is a
  // small custom row instead, with both real mouse clicks and keyboard nav.
  const renderer = useRenderer()
  const handleKey = (key: KeyEvent) => {
    if (!props.focused) return
    if (key.name !== "left" && key.name !== "right") return
    const currentIndex = Math.max(0, tabs.indexOf(props.value))
    const delta = key.name === "left" ? -1 : 1
    const next = tabs[Math.min(tabs.length - 1, Math.max(0, currentIndex + delta))]
    if (next) props.onChange(next)
  }
  renderer.keyInput.on("keypress", handleKey)
  onCleanup(() => renderer.keyInput.off("keypress", handleKey))

  return (
    <box height={2} flexShrink={0} flexDirection="row" paddingLeft={1}>
      <For each={tabs}>
        {(tab) => {
          const isActive = () => tab === props.value
          const label = () => labelFor(tab, props.issueCount)
          return (
            <box width={TAB_WIDTH} flexDirection="column" onMouseDown={() => props.onChange(tab)}>
              <text fg={isActive() ? theme.accent : props.focused ? theme.text : theme.textMuted}>
                {label()}
              </text>
              <text fg={isActive() ? theme.accent : theme.background}>
                {"▬".repeat(Math.min(TAB_WIDTH, label().length))}
              </text>
            </box>
          )
        }}
      </For>
    </box>
  )
}
