import type { KeyEvent, ScrollBoxRenderable } from "@opentui/core"
import { useRenderer } from "@opentui/solid"
import { Index, createEffect, createMemo, createSignal, onCleanup } from "solid-js"

import { statusColor, statusMark, isRunningStatus, theme, useSpinnerFrame } from "../theme"
import type { WorkUnitGroup, WorkUnitItem } from "./types"

export interface WorkUnitListProps {
  items: readonly WorkUnitItem[]
  selectedId?: string
  focused: boolean
  showDescriptions: boolean
  summary: string
  onChange: (id: string) => void
  onOpen: (id: string) => void
}

interface GroupChunk {
  group: WorkUnitGroup
  items: WorkUnitItem[]
}

function groupLabel(group: WorkUnitGroup): string {
  if (group === "system") return "SYSTEM"
  if (group === "candidates") return "CANDIDATES"
  return "REPORT"
}

// Guards against pathological content (extremely long binary symbol names,
// or stray control characters) reaching the native text buffer — reported
// as a real crash ("Failed to create TextBuffer") when a candidate's raw
// function name was rendered here unfiltered.
export function sanitizeDisplayText(value: string, maxLength = 120): string {
  // eslint-disable-next-line no-control-regex
  const stripped = value.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "")
  return stripped.length > maxLength ? `${stripped.slice(0, maxLength - 1)}…` : stripped
}

function chunkByGroup(items: readonly WorkUnitItem[]): GroupChunk[] {
  const chunks: GroupChunk[] = []
  for (const item of items) {
    const last = chunks[chunks.length - 1]
    if (last && last.group === item.group) last.items.push(item)
    else chunks.push({ group: item.group, items: [item] })
  }
  return chunks
}

// A run with heavy frontier expansion can produce hundreds of candidates,
// each a permanently-mounted sidebar row (multiple native renderables) for
// the whole session — unlike a chronological log, dropping old candidates
// isn't an option (the user needs to select any of them), so instead only a
// window of rows around the current cursor is ever mounted at once. This is
// the same native-buffer-exhaustion crash ("Failed to create TextBuffer")
// as an unbounded Activity/Full Log, just via a different growing list.
const MAX_CANDIDATE_ROWS = 200

export function windowCandidateRows(
  items: readonly WorkUnitItem[],
  cursorId: string | undefined,
): WorkUnitItem[] {
  if (items.length <= MAX_CANDIDATE_ROWS) return [...items]
  const anchor = cursorId ? items.findIndex((item) => item.id === cursorId) : -1
  const center = anchor >= 0 ? anchor : items.length - 1
  const half = Math.floor(MAX_CANDIDATE_ROWS / 2)
  const start = Math.max(0, Math.min(center - half, items.length - MAX_CANDIDATE_ROWS))
  return items.slice(start, start + MAX_CANDIDATE_ROWS)
}

export function WorkUnitList(props: WorkUnitListProps) {
  const spinner = useSpinnerFrame()
  let scrollbox: ScrollBoxRenderable | undefined
  const [cursor, setCursor] = createSignal(props.selectedId)

  createEffect(() => {
    setCursor(props.selectedId)
  })

  const rowHeight = () => (props.showDescriptions ? 2 : 1)
  const chunks = createMemo(() => {
    const system = props.items.filter((item) => item.group === "system")
    const candidates = windowCandidateRows(
      props.items.filter((item) => item.group === "candidates"),
      cursor(),
    )
    const report = props.items.filter((item) => item.group === "report")
    return chunkByGroup([...system, ...candidates, ...report])
  })
  const positions = createMemo(() => {
    const map = new Map<string, number>()
    let offset = 0
    for (const chunk of chunks()) {
      offset += 1
      for (const item of chunk.items) {
        map.set(item.id, offset)
        offset += rowHeight()
      }
    }
    return map
  })

  createEffect(() => {
    const id = cursor()
    const offset = id ? positions().get(id) : undefined
    if (offset === undefined) return
    queueMicrotask(() => {
      if (!scrollbox) return
      const viewportHeight = scrollbox.viewport.height
      const height = rowHeight()
      if (offset < scrollbox.scrollTop) scrollbox.scrollTo(offset)
      else if (offset + height > scrollbox.scrollTop + viewportHeight) {
        scrollbox.scrollTo(offset + height - viewportHeight)
      }
    })
  })

  // Registered synchronously (not via useKeyboard's onMount) so the very first
  // keypress after mount is never missed.
  const renderer = useRenderer()
  const handleKey = (key: KeyEvent) => {
    if (!props.focused || props.items.length === 0) return
    const currentIndex = Math.max(
      0,
      props.items.findIndex((item) => item.id === cursor()),
    )
    if (key.name === "up" || key.name === "k") {
      const next = props.items[Math.max(0, currentIndex - 1)]
      if (next) {
        setCursor(next.id)
        props.onChange(next.id)
      }
      return
    }
    if (key.name === "down" || key.name === "j") {
      const next = props.items[Math.min(props.items.length - 1, currentIndex + 1)]
      if (next) {
        setCursor(next.id)
        props.onChange(next.id)
      }
      return
    }
    if (key.name === "return" || key.name === "linefeed") {
      const current = props.items[currentIndex]
      if (current) props.onOpen(current.id)
    }
  }
  renderer.keyInput.on("keypress", handleKey)
  onCleanup(() => renderer.keyInput.off("keypress", handleKey))

  return (
    <box flexGrow={1} flexDirection="column">
      <box height={2} flexShrink={0} flexDirection="column" paddingLeft={1}>
        <text fg={theme.text}>Workflow</text>
        <text fg={theme.textMuted}>{props.summary}</text>
      </box>
      <scrollbox
        id="work-unit-list"
        flexGrow={1}
        scrollY
        viewportCulling
        ref={(value) => {
          scrollbox = value
          value.verticalScrollBar.visible = false
          value.horizontalScrollBar.visible = false
        }}
      >
        {/* Index, not For, at both levels: chunks() and each chunk's items
         * rebuild from scratch (new arrays of new objects) on every incoming
         * event — LLM/tool call start/progress/complete, scope updates —
         * which during an active run can be many times a second. For diffs
         * by object identity, so a fresh array on every event tore down and
         * recreated every sidebar row's native renderables that often, for
         * as long as the run lasted — the dominant cause of the whole UI
         * progressively lagging and eventually freezing. Index keys by
         * position instead, reusing each row's existing nodes and updating
         * their bindings in place. */}
        <Index each={chunks()}>
          {(chunk) => (
            <box flexDirection="column" flexShrink={0}>
              <text fg={theme.textMuted}>{`  ${groupLabel(chunk().group)}`}</text>
              <Index each={chunk().items}>
                {(item) => {
                  const isSelected = () => item().id === cursor()
                  const color = () => statusColor(item().status)
                  const mark = () => (isRunningStatus(item().status) ? spinner() : statusMark(item().status))
                  return (
                    <box
                      flexDirection="row"
                      gap={1}
                      paddingLeft={1}
                      border={["left"]}
                      borderColor={color()}
                      backgroundColor={isSelected() ? theme.selection : "transparent"}
                      onMouseDown={() => {
                        setCursor(item().id)
                        props.onOpen(item().id)
                      }}
                    >
                      <text fg={color()}>{mark()}</text>
                      <box flexDirection="column" flexGrow={1} minWidth={1}>
                        <text fg={isSelected() ? theme.accent : theme.text}>
                          {`${item().prefix.slice(1).padEnd(4)} ${sanitizeDisplayText(item().name)}`}
                        </text>
                        {props.showDescriptions ? (
                          <text fg={theme.textMuted}>
                            {`  ${sanitizeDisplayText(item().description)}`}
                          </text>
                        ) : null}
                      </box>
                    </box>
                  )
                }}
              </Index>
            </box>
          )}
        </Index>
      </scrollbox>
    </box>
  )
}
