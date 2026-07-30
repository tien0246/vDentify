import io
import json
import shutil

import pytest

from mcp_servers.binql.codeql_server import (
    CliServerClient,
    CodeQLServerError,
    _read_json_rpc_message,
    _read_nul_message,
    _write_json_rpc_message,
)


def test_json_rpc_framing_round_trip() -> None:
    stream = io.BytesIO()
    message: dict[str, object] = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "evaluation/runQuery",
        "params": {"body": {"queryPath": "/tmp/query.ql"}, "progressId": 7},
    }

    _write_json_rpc_message(stream, message)
    stream.seek(0)

    assert _read_json_rpc_message(stream) == message


def test_json_rpc_rejects_missing_content_length() -> None:
    stream = io.BytesIO(b"Content-Type: application/json\r\n\r\n{}")

    with pytest.raises(CodeQLServerError, match="Content-Length"):
        _read_json_rpc_message(stream)


def test_nul_framing_preserves_command_output() -> None:
    assert _read_nul_message(io.BytesIO(b'{"version":"2.25.0"}\0')) == (
        b'{"version":"2.25.0"}'
    )


@pytest.mark.skipif(shutil.which("codeql") is None, reason="CodeQL CLI is not installed")
def test_cli_server_executes_multiple_commands_in_one_process() -> None:
    codeql = shutil.which("codeql")
    assert codeql is not None
    client = CliServerClient(codeql)
    try:
        first = json.loads(client.run(["version", "--format=json"]))
        process = client._process
        second = json.loads(client.run(["version", "--format=json"]))

        assert first["version"] == second["version"]
        assert client._process is process
    finally:
        client.close()

