import { RGBA, SyntaxStyle } from "@opentui/core";

import { theme } from "./theme";

/** A single shared SyntaxStyle instance for every `<code>` element in the
 * app — creating one consumes a native resource, so it must not be
 * recreated per render/mount. */
let cached: SyntaxStyle | undefined;

export function jsonSyntaxStyle(): SyntaxStyle {
  if (!cached) {
    cached = SyntaxStyle.fromStyles({
      default: { fg: RGBA.fromHex(theme.text) },
      string: { fg: RGBA.fromHex(theme.success) },
      number: { fg: RGBA.fromHex(theme.info) },
      "constant.builtin": { fg: RGBA.fromHex(theme.info) },
      property: { fg: RGBA.fromHex(theme.accent) },
      punctuation: { fg: RGBA.fromHex(theme.textMuted) },
    });
  }
  return cached;
}
