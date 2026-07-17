"""Tests for native BinExport plugin invocation."""

import json
import sys
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from preprocessor.pipeline.binexport import generate_binexport


def test_generate_binexport_invokes_plugin_in_active_ida_session(tmp_path):
    plugin_path = tmp_path / "binexport12_ida64.so"
    plugin_path.touch()
    output_path = tmp_path / 'result "quoted".BinExport'
    output_path.write_bytes(b"stale")
    loader = Mock(return_value=object())

    def export(expression):
        assert expression == f"BinExportBinary({json.dumps(str(output_path))})"
        assert not output_path.exists()
        output_path.write_bytes(b"binexport2")
        return 0

    modules = {
        "ida_loader": SimpleNamespace(load_plugin=loader),
        "idc": SimpleNamespace(eval_idc=export),
    }
    with patch.dict(sys.modules, modules):
        result = generate_binexport(output_path, plugin_path)

    assert result == output_path
    assert output_path.read_bytes() == b"binexport2"
    loader.assert_called_once_with(str(plugin_path))


def test_generate_binexport_rejects_plugin_load_failure(tmp_path):
    plugin_path = tmp_path / "binexport12_ida64.so"
    plugin_path.touch()
    modules = {
        "ida_loader": SimpleNamespace(load_plugin=Mock(return_value=None)),
        "idc": SimpleNamespace(eval_idc=Mock()),
    }

    with patch.dict(sys.modules, modules):
        with pytest.raises(RuntimeError, match="could not load"):
            generate_binexport(tmp_path / "output.BinExport", plugin_path)


def test_generate_binexport_requires_nonempty_output(tmp_path):
    plugin_path = tmp_path / "binexport12_ida64.so"
    plugin_path.touch()
    modules = {
        "ida_loader": SimpleNamespace(load_plugin=Mock(return_value=object())),
        "idc": SimpleNamespace(eval_idc=Mock(return_value=0)),
    }

    with patch.dict(sys.modules, modules):
        with pytest.raises(RuntimeError, match="did not produce output"):
            generate_binexport(tmp_path / "output.BinExport", plugin_path)
