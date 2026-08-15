"""Persistent CodeQL process clients used by the BinQL MCP server."""

from __future__ import annotations

import json
import logging
import os
import signal
import subprocess
import threading
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, cast

logger = logging.getLogger(__name__)

_QUERY_RESULT_SUCCESS = 0
_STDERR_HISTORY_LINES = 200


class CodeQLServerError(RuntimeError):
    """Raised when a persistent CodeQL process cannot complete a request."""


@dataclass
class _PendingRequest:
    event: threading.Event = field(default_factory=threading.Event)
    result: object | None = None
    error: BaseException | None = None


def _write_json_rpc_message(stream: IO[bytes], message: dict[str, object]) -> None:
    payload = json.dumps(message, separators=(",", ":")).encode("utf-8")
    stream.write(f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii"))
    stream.write(payload)
    stream.flush()


def _read_json_rpc_message(stream: IO[bytes]) -> dict[str, object] | None:
    content_length: int | None = None
    while True:
        line = stream.readline()
        if not line:
            return None
        if line in (b"\r\n", b"\n"):
            break
        name, separator, value = line.partition(b":")
        if not separator:
            raise CodeQLServerError(f"Malformed JSON-RPC header: {line!r}")
        if name.strip().lower() == b"content-length":
            content_length = int(value.strip())
    if content_length is None:
        raise CodeQLServerError("JSON-RPC message is missing Content-Length")
    payload = stream.read(content_length)
    if len(payload) != content_length:
        raise CodeQLServerError("CodeQL query server closed during a JSON-RPC message")
    message = json.loads(payload)
    if not isinstance(message, dict):
        raise CodeQLServerError("CodeQL query server returned a non-object JSON-RPC message")
    return cast("dict[str, object]", message)


def _read_nul_message(stream: IO[bytes]) -> bytes | None:
    chunks: list[bytes] = []
    while True:
        byte = stream.read(1)
        if not byte:
            return None
        if byte == b"\0":
            return b"".join(chunks)
        chunks.append(byte)


class _PersistentProcess:
    def __init__(self, command: list[str], name: str) -> None:
        self._command = command
        self._name = name
        self._process: subprocess.Popen[bytes] | None = None
        self._lifecycle_lock = threading.Lock()
        self._stderr_lines: deque[str] = deque(maxlen=_STDERR_HISTORY_LINES)

    @property
    def is_running(self) -> bool:
        process = self._process
        return process is not None and process.poll() is None

    def _start_process(self) -> subprocess.Popen[bytes]:
        with self._lifecycle_lock:
            if self.is_running:
                return cast("subprocess.Popen[bytes]", self._process)
            logger.info("Starting persistent %s: %s", self._name, " ".join(self._command))
            self._stderr_lines.clear()
            process = subprocess.Popen(
                self._command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            self._process = process
            threading.Thread(
                target=self._capture_stderr,
                args=(process,),
                name=f"{self._name}-stderr",
                daemon=True,
            ).start()
            return process

    def _capture_stderr(self, process: subprocess.Popen[bytes]) -> None:
        stderr = process.stderr
        if stderr is None:
            return
        for raw_line in iter(stderr.readline, b""):
            line = raw_line.decode("utf-8", errors="replace").rstrip()
            if line:
                self._stderr_lines.append(line)
                logger.info("%s: %s", self._name, line)

    def _recent_stderr(self) -> str:
        return "\n".join(self._stderr_lines)

    def close(self) -> None:
        with self._lifecycle_lock:
            process = self._process
            self._process = None
        self._terminate_process(process)

    def _discard_process(self, process: subprocess.Popen[bytes]) -> None:
        with self._lifecycle_lock:
            if self._process is process:
                self._process = None
        self._terminate_process(process)

    @staticmethod
    def _terminate_process(process: subprocess.Popen[bytes] | None) -> None:
        if process is None:
            return
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
        process.wait()


class QueryServerClient(_PersistentProcess):
    """Concurrent JSON-RPC client for ``codeql execute query-server2``."""

    def __init__(self, codeql: str, search_path: Path) -> None:
        self.search_path = search_path
        super().__init__(
            [
                codeql,
                "execute",
                "query-server2",
                "--threads=0",
                f"--search-path={search_path}",
            ],
            "CodeQL query server",
        )
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, _PendingRequest] = {}
        self._next_request_id = 1
        self._reader_process: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        process = self._start_process()
        with self._lifecycle_lock:
            if self._reader_process is process:
                return
            self._reader_process = process
            threading.Thread(
                target=self._read_responses,
                args=(process,),
                name="CodeQL-query-server-responses",
                daemon=True,
            ).start()

    def request(self, method: str, body: dict[str, object]) -> object:
        self.start()
        process = cast("subprocess.Popen[bytes]", self._process)
        stdin = process.stdin
        if stdin is None:
            raise CodeQLServerError("CodeQL query server stdin is unavailable")

        with self._pending_lock:
            request_id = self._next_request_id
            self._next_request_id += 1
            pending = _PendingRequest()
            self._pending[request_id] = pending
        message: dict[str, object] = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": {"body": body, "progressId": request_id},
        }
        try:
            with self._write_lock:
                _write_json_rpc_message(stdin, message)
        except BaseException:
            with self._pending_lock:
                self._pending.pop(request_id, None)
            raise

        pending.event.wait()
        if pending.error is not None:
            raise CodeQLServerError(str(pending.error)) from pending.error
        return pending.result

    def register_database(self, database_path: Path) -> None:
        result = self.request(
            "evaluation/registerDatabases", {"databases": [str(database_path)]},
        )
        if not isinstance(result, dict):
            raise CodeQLServerError("Database registration returned an invalid result")
        registered = result.get("registeredDatabases")
        if not isinstance(registered, list) or str(database_path) not in registered:
            raise CodeQLServerError(f"CodeQL did not register database {database_path}")

    def run_query(self, database_path: Path, query_path: Path, output_path: Path) -> None:
        result = self.request(
            "evaluation/runQuery",
            {
                "queryPath": str(query_path),
                "outputPath": str(output_path),
                "db": str(database_path),
                "additionalPacks": [],
                "target": {"query": {}},
                "externalInputs": {},
                "singletonExternalInputs": {},
            },
        )
        if not isinstance(result, dict):
            raise CodeQLServerError("Query server returned an invalid evaluation result")
        result_type = result.get("resultType")
        if result_type != _QUERY_RESULT_SUCCESS:
            message = result.get("message") or f"query result type {result_type}"
            raise CodeQLServerError(str(message))

    def _read_responses(self, process: subprocess.Popen[bytes]) -> None:
        stdout = process.stdout
        if stdout is None:
            self._fail_pending(CodeQLServerError("CodeQL query server stdout is unavailable"))
            return
        failure: BaseException | None = None
        try:
            while message := _read_json_rpc_message(stdout):
                request_id = message.get("id")
                if not isinstance(request_id, int):
                    continue
                with self._pending_lock:
                    pending = self._pending.pop(request_id, None)
                if pending is None:
                    continue
                error = message.get("error")
                if error is not None:
                    pending.error = CodeQLServerError(str(error))
                else:
                    pending.result = message.get("result")
                pending.event.set()
        except Exception as error:
            failure = error
        finally:
            details = self._recent_stderr()
            if failure is None:
                failure = CodeQLServerError("CodeQL query server exited")
            if details:
                failure = CodeQLServerError(f"{failure}\n{details}")
            self._fail_pending(failure)

    def _fail_pending(self, error: BaseException) -> None:
        with self._pending_lock:
            pending_requests = list(self._pending.values())
            self._pending.clear()
        for pending in pending_requests:
            pending.error = error
            pending.event.set()

    def close(self) -> None:
        super().close()
        self._fail_pending(CodeQLServerError("CodeQL query server stopped"))


class CliServerClient(_PersistentProcess):
    """Sequential client for the NUL-framed CodeQL CLI server protocol."""

    def __init__(self, codeql: str) -> None:
        super().__init__([codeql, "execute", "cli-server"], "CodeQL CLI server")
        self._command_lock = threading.Lock()

    def start(self) -> None:
        self._start_process()

    def run(self, arguments: list[str]) -> str:
        with self._command_lock:
            process = self._start_process()
            self._stderr_lines.clear()
            stdin = process.stdin
            stdout = process.stdout
            if stdin is None or stdout is None:
                raise CodeQLServerError("CodeQL CLI server pipes are unavailable")
            stdin.write(json.dumps(arguments).encode("utf-8"))
            stdin.write(b"\0")
            stdin.flush()
            payload = _read_nul_message(stdout)
            if payload is None:
                details = self._recent_stderr()
                self._discard_process(process)
                message = "CodeQL CLI server exited before completing the command"
                if details:
                    message = f"{message}\n{details}"
                raise CodeQLServerError(message)
            return payload.decode("utf-8", errors="replace")

    def close(self) -> None:
        with self._command_lock:
            process = self._process
            if process is not None and process.poll() is None and process.stdin is not None:
                try:
                    process.stdin.write(b'["shutdown"]\0')
                    process.stdin.flush()
                except BrokenPipeError:
                    pass
            super().close()


class PersistentCodeQLRuntime:
    """Own one query server and one CLI server for the MCP process lifetime."""

    def __init__(self, codeql: str, search_path: Path) -> None:
        self._query_server = QueryServerClient(codeql, search_path)
        self._cli_server = CliServerClient(codeql)
        self._database_path: Path | None = None
        self._database_lock = threading.Lock()

    @property
    def is_ready(self) -> bool:
        return (
            self._database_path is not None
            and self._query_server.is_running
            and self._cli_server.is_running
        )

    def start(self, database_path: str) -> None:
        database = Path(database_path)
        with self._database_lock:
            if self._database_path == database and self.is_ready:
                return
            if self._database_path is not None and self._database_path != database:
                raise CodeQLServerError(
                    "A persistent BinQL server cannot switch databases during its lifetime",
                )
            query_server_was_running = self._query_server.is_running
            self._query_server.start()
            if self._database_path is None or not query_server_was_running:
                self._query_server.register_database(database)
            self._cli_server.start()
            self._database_path = database

    def compile_query(self, database_path: str, query_path: str, dbscheme: str) -> str | None:
        self.start(database_path)
        try:
            self._cli_server.run(
                [
                    "query",
                    "compile",
                    "--check-only",
                    f"--dbscheme={dbscheme}",
                    f"--search-path={self._query_server.search_path}",
                    query_path,
                ],
            )
        except CodeQLServerError as error:
            message = str(error)
            self._cli_server.start()
            return message
        return None

    def execute_query(self, database_path: str, query_path: str, output_path: str) -> None:
        self.start(database_path)
        self._query_server.run_query(
            Path(database_path), Path(query_path), Path(output_path),
        )

    def decode_json(self, bqrs_path: str) -> str:
        return self._cli_server.run(["bqrs", "decode", "--format=json", bqrs_path])

    def decode_text(self, bqrs_path: str) -> str:
        return self._cli_server.run(["bqrs", "decode", bqrs_path])

    def close(self) -> None:
        self._query_server.close()
        self._cli_server.close()
        self._database_path = None
