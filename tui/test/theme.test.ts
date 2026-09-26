import { afterEach, beforeEach, expect, test } from "bun:test"

import { theme, themeMode, toggleTheme } from "../src/theme"

// toggleTheme mutates process-wide state, so restore dark mode (the
// documented default) after every test regardless of pass/fail.
beforeEach(() => {
  if (themeMode() !== "dark") toggleTheme()
})

afterEach(() => {
  if (themeMode() !== "dark") toggleTheme()
})

test("starts in dark mode", () => {
  expect(themeMode()).toBe("dark")
  expect({ ...theme }).toEqual({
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
  })
})

test("toggling switches to Catppuccin Latte", () => {
  toggleTheme()
  expect(themeMode()).toBe("light")
  expect({ ...theme }).toEqual({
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
  })
})

test("toggling twice returns to the exact original dark palette", () => {
  const original = { ...theme }
  toggleTheme()
  toggleTheme()
  expect(themeMode()).toBe("dark")
  expect({ ...theme }).toEqual(original)
})

test("light mode keeps every palette key present with a valid-looking hex color", () => {
  toggleTheme()
  for (const [key, value] of Object.entries(theme)) {
    expect(value, `theme.${key}`).toMatch(/^#[0-9a-fA-F]{6}$/)
  }
})
