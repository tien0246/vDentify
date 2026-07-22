import { describe, expect, test } from "bun:test";

import {
  BackendHandle,
  startBackend,
  type BackendSubprocess,
  type SpawnBackend,
} from "../src/backend";
import {
  NdjsonParser,
  PROTOCOL_SCHEMA_VERSION,
  ProtocolError,
  type EventEnvelope,
} from "../src/protocol";

function event(sequence = 1): EventEnvelope {
  return {
    schema_version: PROTOCOL_SCHEMA_VERSION,
    sequence,
    timestamp: "2026-07-21T00:00:00Z",
    run_id: "run-1",
    scope_id: "preprocessing",
    parent_scope_id: null,
    candidate_id: null,
    group: "preprocessing",
    category: "lifecycle",
    name: "scope.started",
    status: "running",
    message: "Preprocessing",
    operation_id: null,
    data: {},
  };
}

function ndjson(...events: EventEnvelope[]): string {
  return `${events.map((item) => JSON.stringify(item)).join("\n")}\n`;
}

function byteStream(...chunks: string[]): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  return new ReadableStream({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });
}

describe("NDJSON parser", () => {
  test("parses one event in one chunk", () => {
    const events: EventEnvelope[] = [];
    const parser = new NdjsonParser({ onEvent: (item) => events.push(item) });
    parser.push(ndjson(event()));
    parser.finish();
    expect(events).toEqual([event()]);
  });

  test("parses multiple events in one chunk", () => {
    const events: EventEnvelope[] = [];
    const parser = new NdjsonParser({ onEvent: (item) => events.push(item) });
    parser.push(ndjson(event(1), event(2)));
    parser.finish();
    expect(events.map((item) => item.sequence)).toEqual([1, 2]);
  });

  test("keeps an event split across chunks", () => {
    const events: EventEnvelope[] = [];
    const parser = new NdjsonParser({ onEvent: (item) => events.push(item) });
    const line = ndjson(event());
    parser.push(line.slice(0, 19));
    parser.push(line.slice(19));
    parser.finish();
    expect(events).toEqual([event()]);
  });

  test("reports invalid JSON and continues", () => {
    const errors: ProtocolError[] = [];
    const events: EventEnvelope[] = [];
    const parser = new NdjsonParser({
      onEvent: (item) => events.push(item),
      onError: (error) => errors.push(error),
    });
    parser.push(`not-json\n${ndjson(event())}`);
    parser.finish();
    expect(errors[0]?.kind).toBe("invalid-json");
    expect(events).toHaveLength(1);
  });

  test("rejects unknown schema versions", () => {
    const errors: ProtocolError[] = [];
    const parser = new NdjsonParser({ onEvent: () => {}, onError: (error) => errors.push(error) });
    parser.push(`${JSON.stringify({ ...event(), schema_version: 99 })}\n`);
    parser.finish();
    expect(errors[0]?.kind).toBe("unknown-schema");
  });
});

describe("backend process", () => {
  test("uses the launcher Python, forwards arguments, stderr, events, and exit", async () => {
    const received: EventEnvelope[] = [];
    const diagnostics: string[] = [];
    let command: string[] = [];
    let cwd = "";
    const spawn: SpawnBackend = (nextCommand, _environment, workingDirectory) => {
      command = nextCommand;
      cwd = workingDirectory;
      return {
        stdout: byteStream(ndjson(event())),
        stderr: byteStream("first diagnostic\n", "second diagnostic\n"),
        exited: Promise.resolve(7),
        kill() {},
      };
    };
    const backend = startBackend(["--vuln", "before"], {
      onEvent: (item) => received.push(item),
      onDiagnostic: (line) => diagnostics.push(line),
    }, {
      python: "/venv/bin/python",
      spawn,
      environment: {
        PATCHPOC_PYTHON: "/venv/bin/python",
        PATCHPOC_PROJECT_ROOT: "/workspace/patchpoc",
      },
    });

    expect(await backend.wait()).toBe(7);
    expect(backend.exitCode).toBe(7);
    expect(command).toEqual([
      "/venv/bin/python",
      "-m",
      "patchpoc.runtime.structured_backend",
      "--vuln",
      "before",
    ]);
    expect(cwd).toBe("/workspace/patchpoc");
    expect(received).toEqual([event()]);
    expect(diagnostics).toEqual(["first diagnostic", "second diagnostic"]);
  });

  test("stop sends a graceful interrupt", () => {
    const signals: (number | NodeJS.Signals | undefined)[] = [];
    const subprocess: BackendSubprocess = {
      stdout: byteStream(),
      stderr: byteStream(),
      exited: new Promise(() => {}),
      kill(signal) { signals.push(signal); },
    };
    const backend = new BackendHandle(subprocess, {
      onEvent: () => {},
      onDiagnostic: () => {},
    }, 60_000);
    backend.stop();
    backend.stop();
    expect(signals).toEqual(["SIGINT"]);
  });
});
