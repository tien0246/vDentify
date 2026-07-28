import { NdjsonParser, type EventEnvelope, type ProtocolError } from "./protocol";

export const BACKEND_SHUTDOWN_TIMEOUT_MS = 5_000;

export interface BackendSubprocess {
  stdout: ReadableStream<Uint8Array>;
  stderr: ReadableStream<Uint8Array>;
  exited: Promise<number>;
  kill(signal?: number | NodeJS.Signals): void;
}

export type SpawnBackend = (
  command: string[],
  environment: Record<string, string>,
  workingDirectory: string,
) => BackendSubprocess;

export interface BackendCallbacks {
  onEvent: (event: EventEnvelope) => void;
  onDiagnostic: (line: string) => void;
  onProtocolError?: (error: ProtocolError) => void;
  onExit?: (exitCode: number) => void;
}

export interface BackendOptions {
  python?: string;
  environment?: Record<string, string | undefined>;
  spawn?: SpawnBackend;
  shutdownTimeoutMs?: number;
  workingDirectory?: string;
}

function currentEnvironment(): Record<string, string> {
  return Object.fromEntries(
    Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined),
  );
}

function defaultSpawn(
  command: string[],
  environment: Record<string, string>,
  workingDirectory: string,
): BackendSubprocess {
  // Bun.spawn is the sole external process boundary; configured pipes make these concrete streams.
  return Bun.spawn(command, {
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
    env: environment,
    cwd: workingDirectory,
  }) as unknown as BackendSubprocess;
}

async function readStream(
  stream: ReadableStream<Uint8Array>,
  onChunk: (chunk: Uint8Array) => void,
  onFinish: () => void,
): Promise<void> {
  const reader = stream.getReader();
  try {
    for (;;) {
      const result = await reader.read();
      if (result.done) break;
      onChunk(result.value);
    }
  } finally {
    reader.releaseLock();
    onFinish();
  }
}

class StderrLineParser {
  private readonly decoder = new TextDecoder();
  private buffered = "";

  constructor(private readonly onLine: (line: string) => void) {}

  push(chunk: Uint8Array): void {
    this.buffered += this.decoder.decode(chunk, { stream: true });
    this.drain();
  }

  finish(): void {
    this.buffered += this.decoder.decode();
    this.drain();
    if (this.buffered.length > 0) this.onLine(this.buffered.replace(/\r$/, ""));
    this.buffered = "";
  }

  private drain(): void {
    let newline = this.buffered.indexOf("\n");
    while (newline >= 0) {
      const line = this.buffered.slice(0, newline).replace(/\r$/, "");
      this.buffered = this.buffered.slice(newline + 1);
      if (line.length > 0) this.onLine(line);
      newline = this.buffered.indexOf("\n");
    }
  }
}

export class BackendHandle {
  private readonly completed: Promise<number>;
  private forceKillTimer: ReturnType<typeof setTimeout> | null = null;
  private stopping = false;
  private code: number | null = null;

  constructor(
    private readonly process: BackendSubprocess,
    callbacks: BackendCallbacks,
    shutdownTimeoutMs: number,
  ) {
    const stdout = new NdjsonParser({
      onEvent: callbacks.onEvent,
      onError: callbacks.onProtocolError ?? ((error) => callbacks.onDiagnostic(error.message)),
    });
    const stderr = new StderrLineParser(callbacks.onDiagnostic);
    const stdoutDone = readStream(process.stdout, (chunk) => stdout.push(chunk), () => stdout.finish());
    const stderrDone = readStream(process.stderr, (chunk) => stderr.push(chunk), () => stderr.finish());

    this.completed = Promise.all([process.exited, stdoutDone, stderrDone]).then(([exitCode]) => {
      this.code = exitCode;
      if (this.forceKillTimer !== null) clearTimeout(this.forceKillTimer);
      callbacks.onExit?.(exitCode);
      return exitCode;
    });
    this.shutdownTimeoutMs = shutdownTimeoutMs;
  }

  private readonly shutdownTimeoutMs: number;

  get exitCode(): number | null {
    return this.code;
  }

  stop(): void {
    if (this.stopping || this.code !== null) return;
    this.stopping = true;
    this.process.kill("SIGINT");
    this.forceKillTimer = setTimeout(() => {
      if (this.code === null) this.process.kill("SIGKILL");
    }, this.shutdownTimeoutMs);
  }

  wait(): Promise<number> {
    return this.completed;
  }
}

export function startBackend(
  arguments_: readonly string[],
  callbacks: BackendCallbacks,
  options: BackendOptions = {},
): BackendHandle {
  const sourceEnvironment = options.environment ?? process.env;
  const python = options.python ?? sourceEnvironment.VDENTIFY_PYTHON;
  if (python === undefined || python.trim() === "") {
    throw new Error("VDENTIFY_PYTHON is required to start the structured backend");
  }
  const environment = options.environment === undefined
    ? currentEnvironment()
    : Object.fromEntries(
        Object.entries(options.environment).filter(
          (entry): entry is [string, string] => entry[1] !== undefined,
        ),
      );
  const spawn = options.spawn ?? defaultSpawn;
  const workingDirectory =
    options.workingDirectory ?? sourceEnvironment.VDENTIFY_PROJECT_ROOT ?? process.cwd();
  const subprocess = spawn(
    [python, "-m", "vdentify.runtime.structured_backend", ...arguments_],
    environment,
    workingDirectory,
  );
  return new BackendHandle(
    subprocess,
    callbacks,
    options.shutdownTimeoutMs ?? BACKEND_SHUTDOWN_TIMEOUT_MS,
  );
}
