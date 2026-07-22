/** Pure helpers for reading the authoritative `<output>/audit/*.jsonl` trail. */

export type AuditRecord = Record<string, unknown>;

export interface AuditPair {
  callId: string;
  kind: "llm" | "tool";
  request?: AuditRecord;
  response?: AuditRecord;
  error?: AuditRecord;
}

export interface EventBackedOperation {
  id: string;
  kind: string;
  status: string;
  elapsedSeconds: number;
  message: string;
  details: Record<string, unknown>;
}

/** Build display data for backend-owned tool operations that have no CrewAI audit row. */
export function pairEventBackedToolOperation(
  operation: EventBackedOperation,
): AuditPair | undefined {
  if (operation.kind !== "tool") return undefined;
  return {
    callId: operation.id,
    kind: "tool",
    request: { arguments: operation.details.arguments },
    response: operation.status === "completed"
      ? {
          output: operation.details.result_preview,
          elapsed_seconds: operation.elapsedSeconds,
        }
      : undefined,
    error: operation.status === "failed"
      ? { error: operation.details.error_preview ?? operation.message }
      : undefined,
  };
}

/** Parse NDJSON, skipping any line that fails to decode rather than throwing. */
export function parseAuditNdjson(text: string): AuditRecord[] {
  const records: AuditRecord[] = [];
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed !== null && typeof parsed === "object") {
        records.push(parsed as AuditRecord);
      }
    } catch {
      continue;
    }
  }
  return records;
}

/** Group request/response/error audit rows sharing one `call_id`. */
export function pairAuditRecords(
  records: readonly AuditRecord[],
  kind: "llm" | "tool",
): Map<string, AuditPair> {
  const pairs = new Map<string, AuditPair>();
  for (const record of records) {
    const callId = record.call_id;
    if (typeof callId !== "string") continue;
    const existing = pairs.get(callId) ?? { callId, kind };
    const event = record.event;
    if (event === "llm_request" || event === "tool_request") existing.request = record;
    else if (event === "llm_response" || event === "tool_response") existing.response = record;
    else if (event === "llm_error" || event === "tool_error") existing.error = record;
    pairs.set(callId, existing);
  }
  return pairs;
}

/** A single oversized request/response body (a verbose tool schema, a long
 * decompiled-source diff, a huge LLM transcript) can exceed what the native
 * renderer's text buffer will allocate, crashing the whole TUI with "Failed
 * to create TextBuffer" — so every audit text field is capped before it
 * ever reaches a `<text>` node. */
const MAX_AUDIT_TEXT_LENGTH = 20_000;

function capText(text: string): string {
  if (text.length <= MAX_AUDIT_TEXT_LENGTH) return text;
  const remaining = text.length - MAX_AUDIT_TEXT_LENGTH;
  return `${text.slice(0, MAX_AUDIT_TEXT_LENGTH)}\n…[truncated, ${remaining.toLocaleString()} more characters]`;
}

/** Render any audit field (string, object, or missing) as readable text. */
export function formatAuditValue(value: unknown): string {
  if (value === undefined || value === null) return "";
  if (typeof value === "string") return capText(value);
  try {
    return capText(JSON.stringify(value, null, 2));
  } catch {
    return capText(String(value));
  }
}

const _ENVELOPE_KEYS = new Set(["run_id", "timestamp", "event", "call_id"]);

/** The full, untruncated audit payload for one request/response/error row. */
export function auditPayload(record: AuditRecord | undefined): string {
  if (!record) return "";
  const entries = Object.entries(record).filter(([key]) => !_ENVELOPE_KEYS.has(key));
  return formatAuditValue(Object.fromEntries(entries));
}

function toChatLine(value: unknown): string | null {
  if (value === null || typeof value !== "object") return null;
  const record = value as AuditRecord;
  if (typeof record.role !== "string") return null;
  const content = record.content;
  const text = typeof content === "string" ? capText(content) : formatAuditValue(content);
  return `[${record.role}]\n${text}`;
}

/** An LLM request's message list as a readable transcript — "[role]\ntext"
 * per turn — instead of one raw JSON array of role/content objects. */
export function formatTranscript(messages: unknown): string {
  if (!Array.isArray(messages)) return formatAuditValue(messages);
  return capText(messages.map((entry) => toChatLine(entry) ?? formatAuditValue(entry)).join("\n\n"));
}

/** Unwrap a plain-string field (the common case for an LLM/tool response)
 * instead of showing it JSON-quoted inside braces alongside other fields. */
export function formatResponseText(record: AuditRecord | undefined, field: string): string {
  if (!record) return "";
  const value = record[field];
  if (typeof value === "string") return capText(value);
  return formatAuditValue(value);
}

/** Compact "elapsed · tokens · cached" stat line, kept separate from the
 * response body so the body itself reads as prose, not a data dump. */
export function formatCallStats(record: AuditRecord | undefined): string {
  if (!record) return "";
  const parts: string[] = [];
  if (typeof record.elapsed_seconds === "number") {
    parts.push(`${record.elapsed_seconds.toFixed(1)}s`);
  }
  const usage = record.usage;
  if (usage !== null && typeof usage === "object") {
    const u = usage as AuditRecord;
    const inTok = u.prompt_tokens ?? u.input_tokens;
    const outTok = u.completion_tokens ?? u.output_tokens;
    if (typeof inTok === "number" || typeof outTok === "number") {
      parts.push(`${inTok ?? 0} in / ${outTok ?? 0} out tokens`);
    }
  }
  if (record.from_cache === true) parts.push("cached");
  return parts.join("  ·  ");
}

/** A flat {key: primitive} object as "key: value" lines — how small tool
 * arguments/output usually look — falling back to pretty JSON for anything
 * with nested objects/arrays, which a line-per-key format can't represent. */
export function formatFlatObject(value: unknown): string {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return formatAuditValue(value);
  }
  const record = value as AuditRecord;
  const isFlat = Object.values(record).every(
    (entry) => entry === null || ["string", "number", "boolean"].includes(typeof entry),
  );
  if (!isFlat) return formatAuditValue(value);
  return capText(
    Object.entries(record)
      .map(([key, entry]) => `${key}: ${entry}`)
      .join("\n"),
  );
}
