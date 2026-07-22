import type { FindingView } from "../report"
import { confidenceColor, cvssColor, severityColor, theme } from "../theme"

export interface FindingCardProps {
  index: number
  finding: FindingView
}

function identityPrefix(finding: FindingView): string {
  return [finding.functionAddress, finding.cweId, finding.cveId].filter(Boolean).join("  ·  ")
}

function callChainLine(finding: FindingView): string {
  return finding.callChain.join("  →  ")
}

function sourceSinkLine(finding: FindingView): string {
  const parts: string[] = []
  if (finding.sourceFunction) parts.push(`source: ${finding.sourceFunction}`)
  if (finding.sinkFunction) parts.push(`sink: ${finding.sinkFunction}`)
  return parts.join("   ")
}

function vectorsLine(finding: FindingView): string {
  return finding.attackVectors.join(", ")
}

export function FindingCard(props: FindingCardProps) {
  const color = () => severityColor(props.finding.severity)
  const identity = () => identityPrefix(props.finding)
  const cvssEstimate = () => props.finding.cvssEstimate
  const hasFeature = () => Boolean(props.finding.featureContext)
  const hasRootCause = () => Boolean(props.finding.rootCause)
  const chain = () => callChainLine(props.finding)
  const sourceSink = () => sourceSinkLine(props.finding)
  const hasExploit = () => Boolean(props.finding.exploitability) || props.finding.attackVectors.length > 0
  const vectors = () => vectorsLine(props.finding)
  const patch = () => props.finding.patchDescription
  const hasPatch = () => Boolean(patch()?.whatChanged || patch()?.howItFixes)
  const confidence = () => props.finding.confidence
  // Rounding to the nearest bar segment made anything ≥95% read as a full
  // 10/10 bar — indistinguishable from actual 100%. Flooring instead (and
  // reserving 10/10 for literal 100%) keeps one segment of track visible
  // any time confidence isn't quite maximum.
  const confidenceFilled = () => {
    const value = Math.max(0, Math.min(1, confidence() ?? 0))
    return value >= 1 ? 10 : Math.min(9, Math.floor(value * 10))
  }

  return (
    <box flexDirection="column" flexShrink={0} marginBottom={1} border borderColor={color()} padding={1}>
      <box flexDirection="row" justifyContent="space-between">
        <text fg={color()}>
          {`#${props.index}  ${props.finding.functionName}${
            props.finding.vulnerabilityType ? `  —  ${props.finding.vulnerabilityType}` : ""
          }`}
        </text>
        <text fg={color()}>
          {`${props.finding.severity.toUpperCase()} · ${props.finding.verified ? "verified" : "suspected"}`}
        </text>
      </box>
      <box flexDirection="row" visible={identity().length > 0 || cvssEstimate() !== undefined}>
        <text fg={theme.textMuted}>
          {identity().length > 0 ? `${identity()}${cvssEstimate() !== undefined ? "  ·  " : ""}` : ""}
        </text>
        <text
          visible={cvssEstimate() !== undefined}
          fg={cvssEstimate() !== undefined ? cvssColor(cvssEstimate()!) : theme.textMuted}
        >
          {cvssEstimate() !== undefined ? `CVSS ${cvssEstimate()!.toFixed(1)}/10.0` : ""}
        </text>
      </box>
      <text visible={hasFeature()} fg={theme.textMuted}>
        {hasFeature() ? props.finding.featureContext : ""}
      </text>

      <text visible={hasRootCause()} fg={theme.accent}>
        {hasRootCause() ? "Root cause" : ""}
      </text>
      <text visible={hasRootCause()} fg={theme.text}>
        {hasRootCause() ? props.finding.rootCause : ""}
      </text>

      <text visible={chain().length > 0} fg={theme.accent}>
        {chain().length > 0 ? "Call chain" : ""}
      </text>
      <text visible={chain().length > 0} fg={theme.info}>
        {chain()}
      </text>
      <text visible={sourceSink().length > 0} fg={theme.textMuted}>
        {sourceSink()}
      </text>

      <text visible={hasExploit()} fg={theme.accent}>
        {hasExploit() ? "Exploitability" : ""}
      </text>
      <text visible={Boolean(props.finding.exploitability)} fg={theme.text}>
        {props.finding.exploitability ?? ""}
      </text>
      <text visible={vectors().length > 0} fg={theme.accent}>
        {vectors().length > 0 ? "Attack vectors" : ""}
      </text>
      <text visible={vectors().length > 0} fg={theme.text}>
        {vectors()}
      </text>

      <text visible={hasPatch()} fg={theme.accent}>
        {hasPatch() ? "Patch description" : ""}
      </text>
      <text visible={Boolean(patch()?.whatChanged)} fg={theme.text}>
        {patch()?.whatChanged ? `What changed: ${patch()!.whatChanged}` : ""}
      </text>
      <text visible={Boolean(patch()?.howItFixes)} fg={theme.text}>
        {patch()?.howItFixes ? `How it fixes: ${patch()!.howItFixes}` : ""}
      </text>

      <box flexDirection="row" visible={confidence() !== undefined}>
        <text fg={theme.accent}>{"Confidence  "}</text>
        {/* Fixed brackets keep the bar's own container visible even at 0%
         * or 100% fill, when there's no track/fill glyph left to imply a
         * boundary on its own — otherwise a full bar reads as a plain
         * colored string, not recognizably a bar. theme.border is deliberately
         * subtle for box borders, too pale to read as a foreground glyph here. */}
        <text fg={theme.textMuted}>{"["}</text>
        <text fg={confidence() !== undefined ? confidenceColor(confidence()!) : theme.text}>
          {"█".repeat(confidenceFilled())}
        </text>
        {/* A distinct, always-visible track color instead of the same fg at a
         * lighter glyph density — the density-only version read as barely
         * there against a dark background. */}
        <text fg={theme.textMuted}>{"░".repeat(10 - confidenceFilled())}</text>
        <text fg={theme.textMuted}>{"]"}</text>
        <text fg={confidence() !== undefined ? confidenceColor(confidence()!) : theme.text}>
          {confidence() !== undefined ? `  ${Math.round(confidence()! * 100)}%` : ""}
        </text>
      </box>
    </box>
  )
}
