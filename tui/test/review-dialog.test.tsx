import { afterEach, describe, expect, test } from "bun:test"
import { testRender } from "@opentui/solid"

import { ReviewDialog } from "../src/components/review-dialog"
import { ReviewDoneDialog } from "../src/components/review-done-dialog"
import type { ReviewOptionValue, ReviewQueueItem } from "../src/review"

let destroy: (() => void) | undefined

afterEach(() => {
  destroy?.()
  destroy = undefined
})

const item: ReviewQueueItem = {
  candidateId: "cand-0001",
  assessmentDigest: "8fa6ce5cf51571ee",
  conclusion: "supported",
  conclusionReason: "The copy leaves the destination extent.",
  findings: [
    {
      functionName: "copy_field",
      functionAddress: "0x401a20",
      cweId: "CWE-787",
      vulnerabilityType: "Buffer Overflow",
    },
  ],
}

interface Harness {
  chosen: ReviewOptionValue | null
  note: string | null
  skipped: number
  closed: number
  focused: number
}

async function renderDialog(focusedOption = 0) {
  const harness: Harness = {
    chosen: null,
    note: null,
    skipped: 0,
    closed: 0,
    focused: focusedOption,
  }
  const setup = await testRender(
    () => (
      <ReviewDialog
        item={item}
        position={1}
        total={3}
        focusedOption={harness.focused}
        mode="decide"
        onSubmitNote={(note) => {
          harness.note = note
        }}
        onFocusOption={(index) => {
          harness.focused = index
        }}
        onChoose={(decision) => {
          harness.chosen = decision
        }}
        onSkip={() => {
          harness.skipped += 1
        }}
        onClose={() => {
          harness.closed += 1
        }}
      />
    ),
    { width: 90, height: 20 },
  )
  destroy = () => setup.renderer.destroy()
  await setup.renderOnce()
  return { setup, harness }
}

describe("review dialog", () => {
  test("shows the candidate, its conclusion, and the findings at stake", async () => {
    const { setup } = await renderDialog()
    const frame = setup.captureCharFrame()
    expect(frame).toContain("cand-0001")
    expect(frame).toContain("supported")
    expect(frame).toContain("1/3")
    expect(frame).toContain("CWE-787")
    expect(frame).toContain("copy_field")
  })

  test("offers the three decisions with the first one selected", async () => {
    const { setup } = await renderDialog()
    const frame = setup.captureCharFrame()
    expect(frame).toContain("Accept")
    expect(frame).toContain("Reject")
    expect(frame).toContain("Needs evidence")
    expect(frame).toContain("❯")
  })

  test("Enter chooses the focused decision", async () => {
    const { setup, harness } = await renderDialog()
    setup.mockInput.pressEnter()
    expect(harness.chosen).toBe("ACCEPT")
  })

  test("the arrow keys move the selection", async () => {
    const { setup, harness } = await renderDialog()
    setup.mockInput.pressArrow("down")
    expect(harness.focused).toBe(1)
    setup.mockInput.pressArrow("up")
    expect(harness.focused).toBe(0)
  })

  test("the selection stops at the ends of the list", async () => {
    const { setup, harness } = await renderDialog(3)
    setup.mockInput.pressArrow("down")
    expect(harness.focused).toBe(3)
  })

  test("a decision answers to its own number", async () => {
    const { setup, harness } = await renderDialog()
    setup.mockInput.pressKey("3")
    expect(harness.chosen).toBe("NEEDS_EVIDENCE")
  })

  test("the fourth row asks to direct the rerun rather than just withhold", async () => {
    const { setup, harness } = await renderDialog(3)
    const frame = setup.captureCharFrame()
    expect(frame).toContain("Write note")
    setup.mockInput.pressEnter()
    expect(harness.chosen).toBe("WRITE_NOTE")
  })

  test("s moves past the candidate without inventing an answer", async () => {
    const { setup, harness } = await renderDialog()
    setup.mockInput.pressKey("s")
    expect(harness.skipped).toBe(1)
    expect(harness.chosen).toBeNull()
  })

  test("a candidate with no classified finding says so", async () => {
    const setup = await testRender(
      () => (
        <ReviewDialog
          item={{ ...item, findings: [] }}
          position={2}
          total={3}
          focusedOption={0}
          mode="decide"
          onFocusOption={() => undefined}
          onChoose={() => undefined}
          onSubmitNote={() => undefined}
          onSkip={() => undefined}
          onClose={() => undefined}
        />
      ),
      { width: 90, height: 20 },
    )
    destroy = () => setup.renderer.destroy()
    await setup.renderOnce()
    expect(setup.captureCharFrame()).toContain("No classified finding")
  })
})

describe("review done dialog", () => {
  test("names what was saved and how to publish it", async () => {
    const setup = await testRender(
      () => (
        <ReviewDoneDialog
          summary="2 accepted · 1 rejected"
          path="/run/output/review-decisions.json"
          command="vdentify --finalize-review"
          focusedOption={0}
          onFocusOption={() => undefined}
          onCopy={() => undefined}
          onClose={() => undefined}
        />
      ),
      { width: 90, height: 20 },
    )
    destroy = () => setup.renderer.destroy()
    await setup.renderOnce()
    const frame = setup.captureCharFrame()
    expect(frame).toContain("Review saved")
    expect(frame).toContain("2 accepted")
    expect(frame).toContain("review-decisions.json")
    expect(frame).toContain("--finalize-review")
  })

  test("Enter runs the focused option", async () => {
    let copied = 0
    let closed = 0
    let focused = 0
    const setup = await testRender(
      () => (
        <ReviewDoneDialog
          summary="1 accepted"
          path="/run/output/review-decisions.json"
          command="vdentify --finalize-review"
          focusedOption={focused}
          onFocusOption={(index) => {
            focused = index
          }}
          onCopy={() => {
            copied += 1
          }}
          onClose={() => {
            closed += 1
          }}
        />
      ),
      { width: 90, height: 20 },
    )
    destroy = () => setup.renderer.destroy()
    await setup.renderOnce()
    setup.mockInput.pressEnter()
    expect(copied).toBe(1)
    expect(closed).toBe(0)
    setup.mockInput.pressArrow("down")
    expect(focused).toBe(1)
  })
})

describe("review dialog note prompt", () => {
  test("asks what to establish and leaves the shortcut keys to the typing", async () => {
    let submitted: string | null = null
    let skipped = 0
    const setup = await testRender(
      () => (
        <ReviewDialog
          item={item}
          position={1}
          total={3}
          focusedOption={3}
          mode="note"
          onFocusOption={() => undefined}
          onChoose={() => undefined}
          onSubmitNote={(note) => {
            submitted = note
          }}
          onSkip={() => {
            skipped += 1
          }}
          onClose={() => undefined}
        />
      ),
      { width: 90, height: 20 },
    )
    destroy = () => setup.renderer.destroy()
    await setup.renderOnce()
    expect(setup.captureCharFrame()).toContain("What should the analyst establish?")
    // "s" is a letter being typed here, not the skip shortcut.
    setup.mockInput.pressKey("s")
    expect(skipped).toBe(0)
    expect(submitted).toBeNull()
  })
})
