export const PROTOCOL_SCHEMA_VERSION = 1 as const;

export const EVENT_GROUPS = [
  "preprocessing",
  "system",
  "initial",
  "frontier",
  "report",
  "finalization",
] as const;

export const EVENT_CATEGORIES = [
  "lifecycle",
  "operation",
  "artifact",
  "metric",
  "diagnostic",
] as const;

export const EVENT_STATUSES = [
  "pending",
  "running",
  "completed",
  "failed",
  "skipped",
  "cancelled",
  "warning",
] as const;

export const EVENT_NAMES = [
  "run.started",
  "run.phase",
  "run.completed",
  "run.failed",
  "run.cancelled",
  "scope.created",
  "scope.started",
  "scope.progress",
  "scope.completed",
  "scope.failed",
  "scope.skipped",
  "candidate.registered",
  "candidate.state",
  "candidate.cache_hit",
  "candidate.cache_miss",
  "operation.started",
  "operation.progress",
  "operation.completed",
  "operation.failed",
  "artifact.ready",
  "metrics.updated",
  "diagnostic.info",
  "diagnostic.warning",
  "diagnostic.error",
] as const;

export type EventGroup = (typeof EVENT_GROUPS)[number];
export type EventCategory = (typeof EVENT_CATEGORIES)[number];
export type EventStatus = (typeof EVENT_STATUSES)[number];
export type EventName = (typeof EVENT_NAMES)[number];
export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };
export type EventData = Record<string, JsonValue>;

export interface EventEnvelope {
  schema_version: typeof PROTOCOL_SCHEMA_VERSION;
  sequence: number;
  timestamp: string;
  run_id: string;
  scope_id: string;
  parent_scope_id: string | null;
  candidate_id: string | null;
  group: EventGroup;
  category: EventCategory;
  name: EventName;
  status: EventStatus;
  message: string;
  operation_id: string | null;
  data: EventData;
}

export type ProtocolErrorKind = "invalid-json" | "invalid-event" | "unknown-schema";

export class ProtocolError extends Error {
  constructor(
    readonly kind: ProtocolErrorKind,
    message: string,
    readonly line: string,
  ) {
    super(message);
    this.name = "ProtocolError";
  }
}

const groupSet = new Set<string>(EVENT_GROUPS);
const categorySet = new Set<string>(EVENT_CATEGORIES);
const statusSet = new Set<string>(EVENT_STATUSES);
const nameSet = new Set<string>(EVENT_NAMES);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNullableString(value: unknown): value is string | null {
  return typeof value === "string" || value === null;
}

function isJsonValue(value: unknown): value is JsonValue {
  if (value === null || ["string", "number", "boolean"].includes(typeof value)) {
    return typeof value !== "number" || Number.isFinite(value);
  }
  if (Array.isArray(value)) {
    return value.every(isJsonValue);
  }
  return isRecord(value) && Object.values(value).every(isJsonValue);
}

/** Validate the untrusted process boundary before events reach application state. */
export function parseEventLine(line: string): EventEnvelope {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch (error) {
    const detail = error instanceof Error ? error.message : "invalid JSON";
    throw new ProtocolError("invalid-json", `Invalid backend JSON: ${detail}`, line);
  }

  if (!isRecord(value)) {
    throw new ProtocolError("invalid-event", "Backend event must be an object", line);
  }
  if (value.schema_version !== PROTOCOL_SCHEMA_VERSION) {
    throw new ProtocolError(
      "unknown-schema",
      `Unsupported protocol schema version: ${String(value.schema_version)}`,
      line,
    );
  }

  const valid =
    Number.isSafeInteger(value.sequence) &&
    (value.sequence as number) >= 0 &&
    typeof value.timestamp === "string" &&
    typeof value.run_id === "string" &&
    typeof value.scope_id === "string" &&
    isNullableString(value.parent_scope_id) &&
    isNullableString(value.candidate_id) &&
    typeof value.group === "string" &&
    groupSet.has(value.group) &&
    typeof value.category === "string" &&
    categorySet.has(value.category) &&
    typeof value.name === "string" &&
    nameSet.has(value.name) &&
    typeof value.status === "string" &&
    statusSet.has(value.status) &&
    typeof value.message === "string" &&
    isNullableString(value.operation_id) &&
    isRecord(value.data) &&
    isJsonValue(value.data);

  if (!valid) {
    throw new ProtocolError("invalid-event", "Backend event has an invalid envelope", line);
  }
  return value as unknown as EventEnvelope;
}

export interface NdjsonParserOptions {
  onEvent: (event: EventEnvelope) => void;
  onError?: (error: ProtocolError) => void;
}

/** Incremental NDJSON parser; TextDecoder streaming preserves split UTF-8 code points. */
export class NdjsonParser {
  private readonly decoder = new TextDecoder();
  private buffered = "";

  constructor(private readonly options: NdjsonParserOptions) {}

  push(chunk: Uint8Array | string): void {
    this.buffered +=
      typeof chunk === "string" ? chunk : this.decoder.decode(chunk, { stream: true });
    this.drainCompleteLines();
  }

  finish(): void {
    this.buffered += this.decoder.decode();
    this.drainCompleteLines();
    if (this.buffered.trim().length > 0) {
      this.parse(this.buffered);
    }
    this.buffered = "";
  }

  private drainCompleteLines(): void {
    let newline = this.buffered.indexOf("\n");
    while (newline >= 0) {
      const line = this.buffered.slice(0, newline).replace(/\r$/, "");
      this.buffered = this.buffered.slice(newline + 1);
      if (line.trim().length > 0) {
        this.parse(line);
      }
      newline = this.buffered.indexOf("\n");
    }
  }

  private parse(line: string): void {
    try {
      this.options.onEvent(parseEventLine(line));
    } catch (error) {
      if (!(error instanceof ProtocolError) || this.options.onError === undefined) {
        throw error;
      }
      this.options.onError(error);
    }
  }
}
