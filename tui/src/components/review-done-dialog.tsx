import type { KeyEvent } from "@opentui/core"
import { useRenderer } from "@opentui/solid"
import { Index, onCleanup } from "solid-js"

import { theme } from "../theme"
import { sanitizeDisplayText } from "./work-unit-list"

const DONE_OPTIONS = [
  { label: "Copy finalize command", hint: "Then run it to republish the report" },
  { label: "Close", hint: "Finalize later" },
] as const

export interface ReviewDoneDialogProps {
  visible?: boolean
  summary: string
  path: string
  command: string
  focusedOption: number
  onFocusOption: (index: number) => void
  onCopy: () => void
  onClose: () => void
}

export function ReviewDoneDialog(props: ReviewDoneDialogProps) {
  const choose = (index: number) => {
    if (index === 0) props.onCopy()
    else props.onClose()
  }

  const renderer = useRenderer()
  const handleKey = (key: KeyEvent) => {
    if (props.visible === false) return
    if (key.name === "escape") {
      props.onClose()
      return
    }
    if (key.name === "up" || key.name === "k") {
      props.onFocusOption(Math.max(0, props.focusedOption - 1))
      return
    }
    if (key.name === "down" || key.name === "j") {
      props.onFocusOption(Math.min(DONE_OPTIONS.length - 1, props.focusedOption + 1))
      return
    }
    if (key.name === "return" || key.name === "linefeed") choose(props.focusedOption)
  }
  renderer.keyInput.on("keypress", handleKey)
  onCleanup(() => renderer.keyInput.off("keypress", handleKey))

  return (
    <box
      id="review-done-dialog"
      visible={props.visible ?? true}
      position="absolute"
      width="70%"
      height={9 + DONE_OPTIONS.length}
      left="15%"
      top={2}
      border
      borderColor={theme.borderFocus}
      backgroundColor={theme.surface}
      flexDirection="column"
      padding={1}
      zIndex={20}
    >
      <box height={1} flexDirection="row" gap={1}>
        <text fg={theme.success}>Review saved</text>
        <text fg={theme.textMuted}>{props.summary}</text>
      </box>
      <text fg={theme.textMuted}>{sanitizeDisplayText(props.path, 200)}</text>
      <box height={1} />
      <text fg={theme.text}>Only accepted assessments become confirmed findings:</text>
      <text fg={theme.info}>{sanitizeDisplayText(props.command, 200)}</text>
      <box height={1} />
      <Index each={DONE_OPTIONS}>
        {(option, index) => {
          const focused = () => index === props.focusedOption
          return (
            <box
              height={1}
              flexDirection="row"
              gap={1}
              backgroundColor={focused() ? theme.selection : "transparent"}
              onMouseDown={() => choose(index)}
            >
              <text fg={focused() ? theme.accent : theme.textMuted}>{focused() ? "❯" : " "}</text>
              <text fg={focused() ? theme.accent : theme.text}>
                {option().label.padEnd(24)}
              </text>
              <text fg={theme.textMuted}>{option().hint}</text>
            </box>
          )
        }}
      </Index>
      <box height={1} flexDirection="row" gap={1}>
        <text fg={theme.accent}>↑↓</text>
        <text fg={theme.textMuted}>move</text>
        <text fg={theme.textMuted}>·</text>
        <text fg={theme.accent}>enter</text>
        <text fg={theme.textMuted}>select</text>
        <text fg={theme.textMuted}>·</text>
        <text fg={theme.accent}>esc</text>
        <text fg={theme.textMuted}>close</text>
      </box>
    </box>
  )
}
