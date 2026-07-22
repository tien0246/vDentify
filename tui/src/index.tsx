import { render } from "@opentui/solid"

import { App } from "./app"

await render(App, {
  targetFps: 30,
  exitOnCtrlC: false,
})
