from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
QL_PACK_ROOT = REPOSITORY_ROOT / "ql"
DBSCHEME = REPOSITORY_ROOT / "schemas" / "binary.dbscheme"


def _run_codeql(codeql: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [codeql, *arguments],
        capture_output=True,
        check=False,
        text=True,
    )


def _assert_codeql_succeeded(result: subprocess.CompletedProcess[str]) -> None:
    assert result.returncode == 0, "\n".join(
        part for part in (result.stdout.strip(), result.stderr.strip()) if part
    )


def test_public_facade_compiles_from_pack_root(tmp_path: Path) -> None:
    codeql = shutil.which("codeql")
    assert codeql is not None, "CodeQL CLI is required for the QL compile contract"

    workspace = tmp_path / "workspace"
    pack_root = workspace / "binary-queries"
    shutil.copytree(QL_PACK_ROOT, pack_root)

    schema = workspace / "binary.dbscheme"
    shutil.copy2(DBSCHEME, schema)
    trap_directory = workspace / "trap"
    trap_directory.mkdir()
    dataset = workspace / "dataset"

    _assert_codeql_succeeded(
        _run_codeql(
            codeql,
            "dataset",
            "import",
            f"--dbscheme={schema}",
            str(dataset),
            str(trap_directory),
        ),
    )
    _assert_codeql_succeeded(
        _run_codeql(
            codeql,
            "dataset",
            "measure",
            f"--output={schema}.stats",
            str(dataset),
        ),
    )

    smoke_query = pack_root / "PublicFacadeSmoke.ql"
    smoke_query.write_text(
        """import Binary

from
  Binary::Function caller, Binary::Function callee,
  Binary::MicrocodeOperand definition, Binary::MicrocodeOperand use,
  Binary::MicrocodeDefUseEdge microcodeEdge,
  Binary::FunctionMicrocodeSummary microcodeSummary,
  Binary::MicrocodeKeyInstruction keyInstruction,
  Binary::PseudocodeExpression source, Binary::PseudocodeExpression sink
where
  Binary::ControlFlow::callGraphEdge(caller, callee)
  or Binary::LocalFlow::definitionReachesUse(definition, use)
  or Binary::LocalFlow::definitionReachesUseProvenance(definition, use) =
    "microcode_same_block_def_use"
  or microcodeEdge.getFunction() = caller and
    microcodeEdge.getDefinition() = definition and
    microcodeEdge.getUse() = use
  or Binary::DecompileFlow::flowsTo(source, sink)
  or exists(Binary::FunctionAnalysisStatus status |
    status.getFunction() = caller and (status.succeeded() or status.failed()))
  or exists(Binary::MicrocodeCallInfoOperand callInfo |
    callInfo.getArgument(0) = definition)
  or microcodeSummary.getFunction() = caller
  or keyInstruction.getFunction() = caller and keyInstruction.isCall()
  or exists(Binary::Instruction instruction, Binary::Function other |
    instruction.getFunction() = caller and
    instruction.getFunction() = other and other != caller)
select caller
""",
        encoding="utf-8",
    )

    _assert_codeql_succeeded(
        _run_codeql(
            codeql,
            "query",
            "compile",
            "--check-only",
            f"--dbscheme={schema}",
            f"--search-path={workspace}",
            str(smoke_query),
        ),
    )

    from mcp_servers.binql.server import _build_function_context_query_from_filter

    context_query = pack_root / "FunctionContextSmoke.ql"
    context_query.write_text(
        _build_function_context_query_from_filter(
            'input.getRole() = "before" and f.getName() = "function"',
        ),
        encoding="utf-8",
    )
    _assert_codeql_succeeded(
        _run_codeql(
            codeql,
            "query",
            "compile",
            "--check-only",
            f"--dbscheme={schema}",
            f"--search-path={workspace}",
            str(context_query),
        ),
    )


def test_shared_tail_relations_allow_multiple_owners() -> None:
    schema = DBSCHEME.read_text(encoding="utf-8")

    assert "#keyset[function, instruction]\nfunction_instructions(" in schema
    relation_prefix = schema.split("basic_block_instructions(", 1)[0].rsplit(");", 1)[-1]
    assert "#keyset[instruction]" not in relation_prefix


def test_decompile_flow_crosses_no_call() -> None:
    """`flowsTo` relates expressions in one function body and nothing further.

    Both interprocedural steps this module once had were context-insensitive. The
    return step joined a callee's return value to every call of that callee, without
    distinguishing the invocation that consumed it. The argument step matched a call
    argument to a callee parameter by position alone, so a value entering one callsite
    reached uses reachable only from another. Restoring either needs the step tied to
    the invocation it belongs to.
    """
    source = (QL_PACK_ROOT / "dataflow" / "DecompileFlow.qll").read_text(
        encoding="utf-8",
    )

    assert "argumentStep" not in source
    assert "returnStep" not in source
    assert "getCallee()" not in source
    assert "TypeModel::getArgument" not in source
