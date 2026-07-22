import type { CliRenderer } from "@opentui/core"

const ANSI_SEQUENCE = new RegExp(
  "[\\u001b\\u009b][[\\]\\()#;?]*" +
    "(?:(?:(?:[a-zA-Z\\d]*(?:;[-a-zA-Z\\d\\/#&.:=?%@~_]+)*)?\\u0007)|" +
    "(?:(?:\\d{1,4}(?:[;:]\\d{0,4})*)?[\\dA-PR-TZcf-nq-uy=><~]))",
  "g",
)

export function stripAnsi(value: string): string {
  return value.replace(ANSI_SEQUENCE, "")
}

export type ClipboardFallback = (text: string) => Promise<void>

async function clipboardyFallback(text: string): Promise<void> {
  const clipboard = await import("clipboardy")
  await clipboard.default.write(text)
}

export async function copyText(
  renderer: Pick<CliRenderer, "copyToClipboardOSC52">,
  value: string,
  fallback: ClipboardFallback = clipboardyFallback,
): Promise<string> {
  const text = stripAnsi(value)
  if (!text) return text
  if (!renderer.copyToClipboardOSC52(text)) await fallback(text)
  return text
}
