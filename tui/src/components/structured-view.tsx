import type { ScrollBoxRenderable } from "@opentui/core"

import { jsonSyntaxStyle } from "../code-style"
import { theme } from "../theme"

export interface StructuredViewProps {
  value: unknown
  emptyMessage: string
  id?: string
  registerJump?: (jump: () => void) => void
}

function isEmptyValue(value: unknown): boolean {
  if (value === undefined || value === null) return true
  if (Array.isArray(value)) return value.length === 0
  if (typeof value === "object") return Object.keys(value).length === 0
  return false
}

function stringify(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2) ?? String(value);
  } catch {
    return String(value);
  }
}

// Rendered via a single native <code> element instead of one <text>/<box>
// per line: an artifact of any size — a huge embedded diff, thousands of
// array entries — costs exactly one native renderable this way, instead of
// exhausting the renderer's native allocator the way a line-per-node JSON
// tree did ("Failed to create TextBuffer" / "Failed to create native
// renderable" on real, large evidence bundles).
export function StructuredView(props: StructuredViewProps) {
  const empty = () => isEmptyValue(props.value)
  const content = () => (empty() ? "" : stringify(props.value))
  let scrollbox: ScrollBoxRenderable | undefined
  props.registerJump?.(() => {
    if (!scrollbox) return
    scrollbox.scrollTo(Math.max(0, scrollbox.scrollHeight - scrollbox.viewport.height))
  })
  return (
    <scrollbox
      id={props.id}
      ref={(value) => {
        scrollbox = value
      }}
      flexGrow={1}
      scrollY
    >
      <text visible={empty()} fg={theme.textMuted}>
        {empty() ? props.emptyMessage : ""}
      </text>
      <code
        visible={!empty()}
        filetype="json"
        content={content()}
        syntaxStyle={jsonSyntaxStyle()}
        fg={theme.text}
        selectable
        flexShrink={0}
      />
    </scrollbox>
  )
}
