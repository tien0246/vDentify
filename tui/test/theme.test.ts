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
  expect(theme.background).toBe("#11110f")
})

test("toggling switches to a distinct light palette", () => {
  const darkBackground = theme.background
  const darkAccent = theme.accent
  toggleTheme()
  expect(themeMode()).toBe("light")
  expect(theme.background).not.toBe(darkBackground)
  expect(theme.accent).not.toBe(darkAccent)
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
