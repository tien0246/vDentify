import type { KeyEvent } from "@opentui/core"
import { useRenderer } from "@opentui/solid"
import { Index, onCleanup } from "solid-js"

import {
  REVIEW_OPTIONS,
  type ReviewOptionValue,
  type ReviewQueueItem,
} from "../review"
import { theme } from "../theme"
import { sanitizeDisplayText } from "./work-unit-list"

/** Findings listed before the prompt. Past this the reviewer is reading the
 * artifact file, not a dialog, so the rest are counted rather than listed. */
const MAX_LISTED_FINDINGS = 4

export interface ReviewDialogProps {
  visible?: boolean
  item: ReviewQueueItem
  position: number
  total: number
  focusedOption: number
  /** "note" asks what the analyst should establish, after NEEDS_EVIDENCE. */
  mode: "decide" | "note"
  onFocusOption: (index: number) => void
  onChoose: (value: ReviewOptionValue) => void
  onSubmitNote: (note: string) => void
  onSkip: () => void
  onClose: () => void
}

function conclusionColor(conclusion: string): string {
  if (conclusion === "supported") return theme.error
  if (conclusion === "rejected") return theme.success
  return theme.warning
}

export function ReviewDialog(props: ReviewDialogProps) {
  const listed = () => props.item.findings.slice(0, MAX_LISTED_FINDINGS)
  const hidden = () => Math.max(0, props.item.findings.length - MAX_LISTED_FINDINGS)
  const findingRows = () => Math.max(1, listed().length) + (hidden() > 0 ? 1 : 0)
  // Border, padding, header, reason, the finding block, a blank line, the
  // options, a blank line, and the key hint.
  const height = () =>
    2 + 2 + 1 + 1 + findingRows() + 1 +
    (props.mode === "note" ? 2 : REVIEW_OPTIONS.length) + 1 + 1

  const renderer = useRenderer()
  const handleKey = (key: KeyEvent) => {
    if (props.visible === false) return
    // While the note is being typed the input owns every key: "s" is a letter
    // the reviewer is writing, not the skip shortcut. Enter arrives through the
    // input's own onSubmit instead.
    if (props.mode === "note") return
    if (key.name === "escape") {
      props.onClose()
      return
    }
    if (key.name === "up" || key.name === "k") {
      props.onFocusOption(Math.max(0, props.focusedOption - 1))
      return
    }
    if (key.name === "down" || key.name === "j") {
      props.onFocusOption(Math.min(REVIEW_OPTIONS.length - 1, props.focusedOption + 1))
      return
    }
    if (key.name === "s") {
      props.onSkip()
      return
    }
    // The three options also answer to their own number, so a reviewer working
    // through a long queue never has to walk the cursor back to the top.
    const shortcut = Number.parseInt(key.name ?? "", 10)
    if (shortcut >= 1 && shortcut <= REVIEW_OPTIONS.length) {
      const chosen = REVIEW_OPTIONS[shortcut - 1]
      if (chosen) props.onChoose(chosen.value)
      return
    }
    if (key.name === "return" || key.name === "linefeed") {
      const option = REVIEW_OPTIONS[props.focusedOption]
      if (option) props.onChoose(option.value)
    }
  }
  renderer.keyInput.on("keypress", handleKey)
  onCleanup(() => renderer.keyInput.off("keypress", handleKey))

  return (
    <box
      id="review-dialog"
      visible={props.visible ?? true}
      position="absolute"
      width="70%"
      height={height()}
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
        <text fg={theme.accent}>Review</text>
        <text fg={theme.textMuted}>{`${props.position}/${props.total}`}</text>
        <text fg={theme.textMuted}>·</text>
        <text fg={theme.text}>{sanitizeDisplayText(props.item.candidateId, 40)}</text>
        <text fg={conclusionColor(props.item.conclusion)}>{props.item.conclusion}</text>
      </box>
      <text fg={theme.textMuted}>{sanitizeDisplayText(props.item.conclusionReason)}</text>
      {listed().length === 0 ? (
        <text fg={theme.disabled}>No classified finding — nothing is withheld either way</text>
      ) : (
        <Index each={listed()}>
          {(finding) => (
            <box height={1} flexDirection="row" gap={1}>
              <text fg={theme.warning}>{finding().cweId}</text>
              <text fg={theme.text}>{sanitizeDisplayText(finding().functionName, 30)}</text>
              <text fg={theme.textMuted}>
                {sanitizeDisplayText(finding().vulnerabilityType, 40)}
              </text>
            </box>
          )}
        </Index>
      )}
      {hidden() > 0 ? <text fg={theme.disabled}>{`+${hidden()} more finding(s)`}</text> : null}
      <box height={1} />
      {props.mode === "note" ? (
        <box height={2} flexDirection="column">
          <text fg={theme.text}>What should the analyst establish?</text>
          <input
            focused
            placeholder="e.g. show that the collector reclaims this value during the span"
            onSubmit={(value) => props.onSubmitNote(typeof value === "string" ? value : "")}
          />
        </box>
      ) : (
        <Index each={REVIEW_OPTIONS}>
          {(option, index) => {
            const focused = () => index === props.focusedOption
            return (
              <box
                height={1}
                flexDirection="row"
                gap={1}
                backgroundColor={focused() ? theme.selection : "transparent"}
                onMouseDown={() => props.onChoose(option().value)}
              >
                <text fg={focused() ? theme.accent : theme.textMuted}>
                  {focused() ? "❯" : " "}
                </text>
                <text fg={theme.textMuted}>{`${index + 1}`}</text>
                <text fg={focused() ? theme.accent : theme.text}>
                  {option().label.padEnd(14)}
                </text>
                <text fg={theme.textMuted}>{option().hint}</text>
              </box>
            )
          }}
        </Index>
      )}
      <box height={1} />
      {props.mode === "note" ? (
        <box height={1} flexDirection="row" gap={1}>
          <text fg={theme.accent}>enter</text>
          <text fg={theme.textMuted}>send the candidate back with this direction</text>
          <text fg={theme.textMuted}>·</text>
          <text fg={theme.textMuted}>empty just withholds it</text>
        </box>
      ) : (
        <box height={1} flexDirection="row" gap={1}>
          <text fg={theme.accent}>↑↓</text>
          <text fg={theme.textMuted}>move</text>
          <text fg={theme.textMuted}>·</text>
          <text fg={theme.accent}>enter</text>
          <text fg={theme.textMuted}>choose</text>
          <text fg={theme.textMuted}>·</text>
          <text fg={theme.accent}>s</text>
          <text fg={theme.textMuted}>skip</text>
          <text fg={theme.textMuted}>·</text>
          <text fg={theme.accent}>esc</text>
          <text fg={theme.textMuted}>close</text>
        </box>
      )}
    </box>
  )
}
