import { For } from "solid-js"

import { theme, themeMode } from "../theme"
import { ActionButton } from "./action-button"
import type { FilterValue } from "./types"

export interface ActionBarProps {
  narrow: boolean
  showBack: boolean
  filter: FilterValue
  focusIndex: number
  onCycleFilter: () => void
  onStop: () => void
  onBack: () => void
  onToggleTheme: () => void
  running: boolean
  onExit: () => void
  showReview: boolean
  reviewLabel: string
  onReview: () => void
}

export function ActionBar(props: ActionBarProps) {
  const actions = () => [
    ...(props.showBack ? [{ label: "Back to list", action: props.onBack }] : []),
    ...(props.showReview ? [{ label: props.reviewLabel, action: props.onReview }] : []),
    ...(!props.narrow
      ? [{ label: `Filter: ${props.filter}`, action: props.onCycleFilter }]
      : []),
    { label: themeMode() === "dark" ? "Light mode" : "Dark mode", action: props.onToggleTheme },
    props.running
      ? { label: "Stop analysis", action: props.onStop, danger: true }
      : { label: "Exit", action: props.onExit },
  ]

  return (
    <box
      id="action-bar"
      height={1}
      flexShrink={0}
      flexDirection="row"
      gap={1}
      paddingLeft={1}
      backgroundColor={theme.surface}
    >
      <box flexDirection="row" gap={1}>
        <text fg={theme.accent}>Tab</text>
        <text fg={theme.textMuted}>focus</text>
        <text fg={theme.textMuted}>·</text>
        <text fg={theme.accent}>Enter</text>
        <text fg={theme.textMuted}>select</text>
        <text fg={theme.textMuted}>·</text>
        <text fg={theme.accent}>Q</text>
        <text fg={theme.textMuted}>quit</text>
      </box>
      <For each={actions()}>
        {(action, index) => (
          <ActionButton
            label={action.label}
            variant={action.danger ? "danger" : "default"}
            focused={props.focusIndex === index()}
            onPress={action.action}
          />
        )}
      </For>
    </box>
  )
}
