import { createSignal, onCleanup } from "solid-js"
import { createStore } from "solid-js/store"

export const spinnerFrames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"] as const

export function useSpinnerFrame(intervalMs = 90): () => string {
  const first: string = spinnerFrames[0]
  const [frame, setFrame] = createSignal<string>(first)
  let index = 0
  const timer = setInterval(() => {
    index = (index + 1) % spinnerFrames.length
    setFrame(spinnerFrames[index] ?? first)
  }, intervalMs)
  onCleanup(() => clearInterval(timer))
  return frame
}

export type ThemeMode = "dark" | "light"

export interface ThemePalette {
  background: string
  surface: string
  surfaceRaised: string
  border: string
  borderFocus: string
  text: string
  textMuted: string
  accent: string
  accentText: string
  success: string
  warning: string
  error: string
  info: string
  selection: string
  disabled: string
}

const macchiatoPalette: ThemePalette = {
  background: "#24273a",
  surface: "#1e2030",
  surfaceRaised: "#363a4f",
  border: "#494d64",
  borderFocus: "#c6a0f6",
  text: "#cad3f5",
  textMuted: "#a5adcb",
  accent: "#c6a0f6",
  accentText: "#181926",
  success: "#a6da95",
  warning: "#eed49f",
  error: "#ed8796",
  info: "#8aadf4",
  selection: "#494d64",
  disabled: "#6e738d",
}

const lattePalette: ThemePalette = {
  background: "#eff1f5",
  surface: "#e6e9ef",
  surfaceRaised: "#ccd0da",
  border: "#acb0be",
  borderFocus: "#8839ef",
  text: "#000000",
  textMuted: "#3c3f52",
  accent: "#8839ef",
  accentText: "#eff1f5",
  success: "#40a02b",
  warning: "#df8e1d",
  error: "#d20f39",
  info: "#1e66f5",
  selection: "#bcc0cc",
  disabled: "#9ca0b0",
}

// VDENTIFY_TUI_THEME=light opens the dashboard in light mode; anything else
// keeps the dark default.
const initialMode: ThemeMode = process.env.VDENTIFY_TUI_THEME === "light" ? "light" : "dark"
const [themeMode, setThemeMode] = createSignal<ThemeMode>(initialMode)
const [theme, setTheme] = createStore<ThemePalette>({
  ...(initialMode === "dark" ? macchiatoPalette : lattePalette),
})

export { theme, themeMode }

export function toggleTheme(): void {
  const next: ThemeMode = themeMode() === "dark" ? "light" : "dark"
  setThemeMode(next)
  setTheme(next === "dark" ? macchiatoPalette : lattePalette)
}

export type StatusTone = "success" | "warning" | "error" | "info" | "muted"

export function statusColor(status: string): string {
  switch (status) {
    case "completed":
    case "done":
    case "supported":
    case "success":
      return theme.success
    case "failed":
    case "agent_error":
    case "rejected":
    case "error":
      return theme.error
    case "running":
    case "investigating":
      return theme.accent
    case "warning":
    case "insufficient":
      return theme.warning
    default:
      return theme.textMuted
  }
}

export function isRunningStatus(status: string): boolean {
  return status === "running" || status === "investigating"
}

export function statusMark(status: string): string {
  if (["completed", "done", "supported", "success"].includes(status)) return "✓"
  if (["failed", "agent_error", "rejected", "error"].includes(status)) return "×"
  if (["warning", "insufficient"].includes(status)) return "!"
  if (isRunningStatus(status)) return "●"
  return "○"
}

export function analysisStatusColor(status: string): string {
  return status === "supported" ? theme.success : theme.warning
}

export function confidenceColor(value: number): string {
  if (value >= 0.7) return theme.success
  if (value >= 0.5) return theme.warning
  return theme.error
}
