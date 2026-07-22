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

const darkPalette: ThemePalette = {
  background: "#11110f",
  surface: "#181816",
  surfaceRaised: "#22221f",
  border: "#38372f",
  borderFocus: "#e6b85c",
  text: "#f1efe8",
  textMuted: "#aaa69b",
  accent: "#e6b85c",
  accentText: "#17150f",
  success: "#83c092",
  warning: "#e6b85c",
  error: "#e67e80",
  info: "#a7c080",
  selection: "#302b20",
  disabled: "#777268",
}

// Everforest Light-inspired — same warm, gold-accented identity as the dark
// palette above, re-tuned for contrast on a cream background instead of a
// naive color inversion.
//
// First pass: the pale original (accent/success/warning/error/info all near
// a 2:1 contrast ratio) was hard to read, so every one got pushed dark for
// contrast. That overshot — pushed dark *and* already fairly desaturated,
// they landed close enough to black that on real hardware (a reduced
// 256-color terminal palette, or just the eye's reduced hue discrimination
// near-black) they all read as "mostly black", exactly the semantic color
// coding they exist for. The fix keeps the same ~4.5–6:1 contrast band but
// picks distinctly *saturated* mid-tones instead of muted near-black ones,
// so red/green/amber/teal stay visually distinct from black and from each
// other, not just technically-passing hex values.
const lightPalette: ThemePalette = {
  background: "#fffbef",
  surface: "#f8f5e4",
  surfaceRaised: "#f2efdf",
  border: "#e0dcc7",
  borderFocus: "#a05a00",
  text: "#332e26",
  textMuted: "#40453a",
  accent: "#a05a00",
  accentText: "#fffbef",
  success: "#2a7d2a",
  warning: "#a05a00",
  error: "#a83232",
  info: "#157a70",
  selection: "#f0e6b8",
  disabled: "#5b5946",
}

const [themeMode, setThemeMode] = createSignal<ThemeMode>("dark")
const [theme, setTheme] = createStore<ThemePalette>({ ...darkPalette })

export { theme, themeMode }

export function toggleTheme(): void {
  const next: ThemeMode = themeMode() === "dark" ? "light" : "dark"
  setThemeMode(next)
  setTheme(next === "dark" ? darkPalette : lightPalette)
}

export type StatusTone = "success" | "warning" | "error" | "info" | "muted"

export function statusColor(status: string): string {
  switch (status) {
    case "completed":
    case "done":
    case "verified":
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
  if (["completed", "done", "verified", "success"].includes(status)) return "✓"
  if (["failed", "agent_error", "rejected", "error"].includes(status)) return "×"
  if (["warning", "insufficient"].includes(status)) return "!"
  if (isRunningStatus(status)) return "●"
  return "○"
}

export function severityColor(severity: string): string {
  switch (severity) {
    case "critical":
    case "high":
      return theme.error
    case "medium":
      return theme.warning
    case "low":
      return theme.success
    default:
      return theme.info
  }
}

export function severityMark(severity: string): string {
  switch (severity) {
    case "critical":
      return "◆"
    case "high":
      return "▲"
    case "medium":
      return "●"
    case "low":
      return "▽"
    default:
      return "○"
  }
}

export function cvssColor(score: number): string {
  if (score >= 9.0) return theme.error
  if (score >= 7.0) return theme.error
  if (score >= 4.0) return theme.warning
  return theme.success
}

export function confidenceColor(value: number): string {
  if (value >= 0.7) return theme.success
  if (value >= 0.5) return theme.warning
  return theme.error
}
