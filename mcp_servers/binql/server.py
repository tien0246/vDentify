"""BinQL MCP Server - query pre-built CodeQL databases.

This server exposes tools to query CodeQL databases that were built
during the Docker preprocessing phase. It does NOT trigger database creation.
"""

import difflib
import hashlib
import itertools
import json
import logging
import os
import re
import shutil
import tempfile
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol, TypedDict, cast

from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import PlainTextResponse

from mcp_servers.binql.codeql_server import CodeQLServerError, PersistentCodeQLRuntime

logger = logging.getLogger(__name__)

mcp = FastMCP("BinQL MCP Server")

MAX_BATCH_CANDIDATES = 100
MAX_CONTEXT_ITEMS = 64
MAX_PAGE_SIZE = 200
# Paging is a transport detail, not part of the question a caller is asking, so
# omitting it must succeed rather than fail. The default page matches what the
# deterministic executor requests explicitly.
#
# Both an omitted argument and an explicit null resolve to these values. The null
# case is not hypothetical: CrewAI's MCP adapter turns every optional parameter
# into ``Optional[int] = None`` and forwards ``offset=None`` when the model leaves
# it out, so a parameter that merely carries a default would still be rejected by
# schema validation before the tool body ran.
DEFAULT_PAGE_OFFSET = 0
DEFAULT_PAGE_SIZE = MAX_PAGE_SIZE

_INVALID_PAGINATION = json.dumps(
    {"status": "failure", "error": "invalid pagination"}
)


def _resolve_pagination(
    offset: int | None,
    limit: int | None,
) -> tuple[int, int] | None:
    """Normalize a page request within the bounded result contract."""
    resolved_offset = DEFAULT_PAGE_OFFSET if offset is None else offset
    resolved_limit = DEFAULT_PAGE_SIZE if limit is None else limit
    if resolved_offset < 0 or resolved_limit < 1:
        return None
    return resolved_offset, min(resolved_limit, MAX_PAGE_SIZE)
MAX_MEMORY_READ_BYTES = 4096
MAX_MEMORY_READ_CACHE_ENTRIES = 1024


def _resolve_ql_lib_dir() -> Path:
    """Locate the shared QL library in an image or source checkout."""
    if configured := os.getenv("VDENTIFY_QL_DIR"):
        ql_dir = Path(configured).expanduser().resolve()
        if not (ql_dir / "Binary.qll").is_file():
            raise RuntimeError(f"VDENTIFY_QL_DIR does not contain Binary.qll: {ql_dir}")
        return ql_dir

    server_path = Path(__file__).resolve()
    candidates = [server_path.parent / "ql", Path.cwd() / "ql"]
    candidates.extend(
        parent / "ql" for parent in server_path.parents if (parent / "pyproject.toml").is_file()
    )
    for candidate in candidates:
        if (candidate / "Binary.qll").is_file():
            return candidate.resolve()
    searched = ", ".join(str(candidate) for candidate in candidates)
    raise RuntimeError(f"Unable to locate ql/Binary.qll; searched: {searched}")


def _resolve_codeql_executable() -> str:
    """Resolve CodeQL from an executable, install directory, or PATH."""
    configured = os.getenv("CODEQL_BINARY_PATH")
    if configured:
        configured_path = Path(configured).expanduser()
        executable = configured_path / "codeql" if configured_path.is_dir() else configured_path
        if executable.is_file() and os.access(executable, os.X_OK):
            return str(executable.resolve())
        if resolved := shutil.which(configured):
            return resolved

    if resolved := shutil.which("codeql"):
        return resolved
    raise RuntimeError("CodeQL executable not found; set CODEQL_BINARY_PATH or add codeql to PATH")


# Temp query files live beside Binary.qll so `import Binary` resolves.
_QL_LIB_DIR = _resolve_ql_lib_dir()
_CODEQL_RUNTIME: PersistentCodeQLRuntime | None = None
_CODEQL_RUNTIME_CREATION_LOCK = threading.Lock()


def _codeql_runtime() -> PersistentCodeQLRuntime:
    global _CODEQL_RUNTIME
    if _CODEQL_RUNTIME is None:
        with _CODEQL_RUNTIME_CREATION_LOCK:
            if _CODEQL_RUNTIME is None:
                _CODEQL_RUNTIME = PersistentCodeQLRuntime(
                    _resolve_codeql_executable(), _QL_LIB_DIR.parent
                )
    return _CODEQL_RUNTIME


InputRole = Literal["before", "after"]


class _LiefBinary(Protocol):
    def get_content_from_virtual_address(
        self, virtual_address: int, size: int
    ) -> bytes | memoryview: ...


@dataclass(frozen=True)
class _MemorySegment:
    name: str
    start: int
    end: int
    permissions: object


@dataclass
class _BinaryMemoryImage:
    path: Path
    logical_name: str
    file_identity: tuple[int, int, int]
    database_identity: tuple[str, int, int]
    binary: _LiefBinary
    segments: tuple[_MemorySegment, ...]
    reads: OrderedDict[tuple[int, int], bytes] = field(default_factory=OrderedDict)
    lock: threading.Lock = field(default_factory=threading.Lock)


_BINARY_IMAGE_CACHE: dict[InputRole, _BinaryMemoryImage] = {}
_BINARY_IMAGE_CACHE_LOCK = threading.Lock()


def _configured_database_path() -> str:
    """Resolve the shared multi-binary database mounted for this analysis."""
    output_root = Path(os.environ.get("VDENTIFY_OUTPUT_ROOT", "/data/output"))
    return _validate_database_path(str(output_root / "codeql-db"))


def _database_has_relation(relation: str) -> bool:
    """Whether the mounted database was extracted with one optional relation.

    A database retains the dbscheme used when it was built. Analysis-only reruns
    may therefore use a database older than the current query pack. Optional
    evidence must be gated on that stored contract instead of making every query
    import a relation the database cannot resolve.
    """
    database = Path(_configured_database_path())
    dbscheme = database / "db-binary" / "binary.dbscheme"
    declaration = re.compile(rf"(?m)^{re.escape(relation)}\s*\(")
    return declaration.search(dbscheme.read_text(encoding="utf-8")) is not None


def _readiness_error() -> str | None:
    """Return why the BinQL service is not ready, or ``None`` when ready."""
    try:
        _resolve_codeql_executable()
        _configured_database_path()
    except (RuntimeError, ValueError) as error:
        return str(error)
    if not _codeql_runtime().is_ready:
        return "Persistent CodeQL runtime is not ready"
    return None


def _validate_database_path(database_path: str) -> str:
    """Validate and normalize a binary CodeQL database path."""
    path = Path(database_path)
    if not path.is_absolute():
        raise ValueError(
            "database_path must be the absolute path supplied by the task "
            f"context, got {database_path!r}"
        )
    resolved = path.resolve()
    output_root = Path(os.environ.get("VDENTIFY_OUTPUT_ROOT", "/data/output")).resolve()
    try:
        resolved.relative_to(output_root)
    except ValueError as error:
        raise ValueError(f"CodeQL database path escapes output root: {database_path!r}") from error
    if not resolved.is_dir():
        raise ValueError(f"CodeQL database directory does not exist: {resolved}")

    dbscheme = resolved / "db-binary" / "binary.dbscheme"
    if not dbscheme.is_file():
        raise ValueError(f"Not a binary CodeQL database: missing {dbscheme}")
    return str(resolved)


def _evidence_reference(role: InputRole, context: dict) -> dict:
    code = context["decompiled_code"]
    address = context["address"]
    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
    identity = hashlib.sha256(f"{role}\0{address}\0decompiled_code".encode()).hexdigest()[
        :24
    ]
    return {
        "evidence_id": identity,
        "role": role,
        "function_name": context["name"],
        "function_address": address,
        "kind": "decompiled_code",
        "line_count": len(code.splitlines()),
        "content_digest": digest,
    }


def _compact_side(
    role: InputRole,
    context: dict | None,
    assembly_digest: str = "",
) -> dict | None:
    if context is None:
        return None
    callers = sorted({entry["name"] for entry in context["callers"]})
    callees = sorted({entry["name"] for entry in context["callees"]})
    strings = sorted({entry["value"] for entry in context["strings"]})
    statuses = sorted(
        context["analysis_status"],
        key=lambda item: (item["stage"], item["status"], item["error_kind"], item["message"]),
    )
    return {
        "role": role,
        "function_name": context["name"],
        "function_address": context["address"],
        "callers": callers[:MAX_CONTEXT_ITEMS],
        "callees": callees[:MAX_CONTEXT_ITEMS],
        "string_references": strings[:MAX_CONTEXT_ITEMS],
        "caller_count": len(callers),
        "callee_count": len(callees),
        "string_reference_count": len(strings),
        "context_truncated": max(len(callers), len(callees), len(strings)) > MAX_CONTEXT_ITEMS,
        "analysis_status": statuses,
        "name_provenance": context.get("name_provenance", {"source": "ida"}),
        "code_reference": _evidence_reference(role, context),
        "assembly_digest": assembly_digest,
    }


def _query_instruction_fingerprints(
    selectors: dict[InputRole, list[str]],
) -> dict[tuple[str, str, str], str]:
    filters = [
        "(input.getRole() = " + json.dumps(role) + " and " + _function_filter(selector) + ")"
        for role, role_selectors in selectors.items()
        for selector in sorted(set(role_selectors))
        if selector
    ]
    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::Instruction instruction, int operandIndex, string operand
        where input.getFile() = f.getFile() and ({" or ".join(filters)}) and
          instruction.getFunction() = f and (
            operandIndex = -1 and operand = ""
            or exists(Binary::Operand op |
              op.getInstruction() = instruction and
              operandIndex = op.getIndex() and (
                exists(Binary::Function target |
                  target = op.getTargetFunction() and
                  operand = "function:" + target.getName())
                or not exists(Binary::Function target |
                    target = op.getTargetFunction()) and
                  exists(Binary::String s |
                    op.getOperandAddress() = s.getStringAddress() and
                    operand = "string:" + s.getValue())
                or not exists(Binary::Function target |
                    target = op.getTargetFunction()) and
                  not exists(Binary::String s |
                    op.getOperandAddress() = s.getStringAddress()) and
                  operand = op.getFormatted()
              ))
          )
        select input.getRole(), f.getName(), f.getAddressStart(),
          instruction.getAddress(), instruction.getMnemonic(), operandIndex, operand
    """
    grouped: dict[tuple[str, str, str], list[tuple[int, int, str, str]]] = {}
    for role, name, function_address, address, mnemonic, index, operand in _run_json_query(query):
        key = (role, name, function_address)
        grouped.setdefault(key, []).append(
            (
                int(address, 16),
                int(index),
                mnemonic,
                operand,
            )
        )
    return {
        key: hashlib.sha256(
            json.dumps(
                [(mnemonic, index, operand) for _, index, mnemonic, operand in sorted(entries)],
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        for key, entries in grouped.items()
    }


@dataclass(frozen=True)
class _StructuredExpressionNode:
    """One persisted CTree expression, independent of rendered pseudocode text."""

    index: int
    parent_index: int
    child_index: int
    child_role: str
    op: str
    local_variable_index: str
    value_kind: str
    value: str


@dataclass
class _StructuredOperation:
    """A direct expression child of a CTree instruction."""

    instruction_index: int
    instruction_address: str
    instruction_op: str
    root_index: int
    root_address: str
    root_op: str
    text: str


class _StructuredOperationRecord(TypedDict):
    """Serialized operation plus extractor-derived semantic traits."""

    instruction_index: str
    instruction_address: str
    instruction_op: str
    expression_index: str
    expression_address: str
    expression_op: str
    text: str
    canonical: str
    signals: list[str]


def _canonical_structured_operation(
    operation: _StructuredOperation,
    nodes: dict[int, _StructuredExpressionNode],
) -> str:
    """Encode CTree shape and leaf semantics without parsing rendered source text.

    Local variables retain IDA's CTree-local index rather than their decompiler
    display name. The remaining leaf values are emitted by the typed CodeQL
    pseudocode model: numeric and string literals, named objects, and helpers.
    """
    children: dict[int, list[_StructuredExpressionNode]] = {}
    for node in nodes.values():
        if node.index != operation.root_index and node.parent_index in nodes:
            children.setdefault(node.parent_index, []).append(node)
    for items in children.values():
        items.sort(key=lambda item: item.child_index)

    visiting: set[int] = set()

    def encode(index: int) -> dict[str, object]:
        node = nodes[index]
        if index in visiting:
            return {"op": node.op, "cycle": True}

        visiting.add(index)
        result: dict[str, object] = {"op": node.op}
        if node.local_variable_index:
            result["local"] = node.local_variable_index
        elif node.value_kind:
            result[node.value_kind] = node.value
        child_items = children.get(index, [])
        if child_items:
            result["children"] = [
                {"role": child.child_role, "value": encode(child.index)}
                for child in child_items
            ]
        visiting.remove(index)
        return result

    if operation.root_index not in nodes:
        return ""
    return json.dumps(encode(operation.root_index), sort_keys=True, separators=(",", ":"))


def _structured_operation_traits(
    operation: _StructuredOperation,
    nodes: dict[int, _StructuredExpressionNode],
    node_traits: dict[int, set[str]],
) -> list[str]:
    """Collect traits emitted by ida-domain for one instruction/root subtree."""
    children: dict[int, list[int]] = {}
    for node in nodes.values():
        children.setdefault(node.parent_index, []).append(node.index)

    indexes = {operation.instruction_index}
    pending = [operation.root_index]
    while pending:
        index = pending.pop()
        if index in indexes:
            continue
        indexes.add(index)
        pending.extend(children.get(index, ()))
    return sorted({
        trait
        for index in indexes
        for trait in node_traits.get(index, ())
    })


def _query_structured_operations(
    selectors: dict[InputRole, list[str]],
) -> dict[tuple[str, str, str], list[_StructuredOperationRecord]]:
    """Return CTree statement roots for each requested function.

    A root expression is the direct child of a CTree instruction. It keeps a
    statement or condition intact without returning every nested expression in
    the tree, which avoids duplicating the same operation many times.
    """
    filters = [
        "(input.getRole() = "
        + json.dumps(role)
        + " and "
        + _function_filter(selector)
        + ")"
        for role, role_selectors in selectors.items()
        for selector in sorted(set(role_selectors))
        if selector
    ]
    if not filters:
        return {}
    root_query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::PseudocodeInstruction instruction,
          Binary::PseudocodeExpression root, string inputRole,
          string functionAddress, int instructionIndex, int rootIndex
        where input.getFile() = f.getFile() and inputRole = input.getRole() and
          functionAddress = f.getAddressStart() and
          instructionIndex = instruction.getIndex() and rootIndex = root.getIndex() and
          ({" or ".join(filters)}) and instruction.getFunction() = f and
          root.getFunction() = f and root.getNode().getParent() = instruction
        select inputRole, f.getName(), functionAddress,
          instructionIndex, instruction.getAddress(), instruction.getOp(),
          rootIndex, root.getAddress(), root.getOp(), root.getText()
        order by inputRole, functionAddress, instructionIndex, rootIndex
    """
    node_query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::PseudocodeExpression expression,
          Binary::PseudocodeNode parent, string inputRole,
          string functionAddress, int expressionIndex, int parentIndex,
          int childIndex, string childRole, string localVariableIndex,
          string valueKind, string value
        where input.getFile() = f.getFile() and inputRole = input.getRole() and
          functionAddress = f.getAddressStart() and
          expressionIndex = expression.getIndex() and parentIndex = parent.getIndex() and
          ({" or ".join(filters)}) and expression.getFunction() = f and
          parent = expression.getNode().getParent() and
          parent.getChild(childIndex) = expression and
          childRole = expression.getNode().getChildRole() and (
            exists(Binary::VariableExpression variable |
              variable = expression and
              localVariableIndex = variable.getVariable().getIndex().toString())
            or
            not exists(Binary::VariableExpression variable | variable = expression) and
              localVariableIndex = ""
          ) and (
            exists(Binary::NumberExpression number |
              number = expression and valueKind = "number" and
              value = number.getSignedValue() + ":" + number.getUnsignedValue())
            or
            exists(Binary::StringExpression literal |
              literal = expression and valueKind = "string" and value = literal.getValue())
            or
            exists(Binary::ObjectExpression object |
              object = expression and valueKind = "object" and value = object.getName())
            or
            exists(Binary::HelperExpression helper |
              helper = expression and valueKind = "helper" and value = helper.getName())
            or
            not exists(Binary::NumberExpression number | number = expression) and
              not exists(Binary::StringExpression literal | literal = expression) and
              not exists(Binary::ObjectExpression object | object = expression) and
              not exists(Binary::HelperExpression helper | helper = expression) and
              valueKind = "" and value = ""
          )
        select inputRole, f.getName(), functionAddress, expressionIndex,
          parentIndex, childIndex, childRole, expression.getOp(),
          localVariableIndex, valueKind, value
        order by inputRole, functionAddress, expressionIndex
    """
    operations: dict[
        tuple[str, str, str], dict[int, _StructuredOperation]
    ] = {}
    for row in _run_json_query(root_query):
        (
            role,
            name,
            function_address,
            instruction_index,
            instruction_address,
            instruction_op,
            root_index,
            root_address,
            root_op,
            text,
        ) = row
        key = (str(role), str(name), str(function_address))
        operations.setdefault(key, {})[int(root_index)] = _StructuredOperation(
            instruction_index=int(instruction_index),
            instruction_address=str(instruction_address),
            instruction_op=str(instruction_op),
            root_index=int(root_index),
            root_address=str(root_address),
            root_op=str(root_op),
            text=str(text),
        )

    nodes: dict[tuple[str, str, str], dict[int, _StructuredExpressionNode]] = {}
    for row in _run_json_query(node_query):
        (
            role,
            name,
            function_address,
            expression_index,
            parent_index,
            child_index,
            child_role,
            expression_op,
            local_variable_index,
            value_kind,
            value,
        ) = row
        key = (str(role), str(name), str(function_address))
        nodes.setdefault(key, {})[int(expression_index)] = _StructuredExpressionNode(
            index=int(expression_index),
            parent_index=int(parent_index),
            child_index=int(child_index),
            child_role=str(child_role),
            op=str(expression_op),
            local_variable_index=str(local_variable_index),
            value_kind=str(value_kind),
            value=str(value),
        )

    traits: dict[tuple[str, str, str], dict[int, set[str]]] = {}
    if _database_has_relation("pseudocode_node_traits"):
        trait_query = f"""
            import Binary
            from Binary::BinaryInput input, Binary::Function f,
              Binary::PseudocodeNode node, string inputRole,
              string functionAddress, int nodeIndex, string trait
            where input.getFile() = f.getFile() and inputRole = input.getRole() and
              functionAddress = f.getAddressStart() and nodeIndex = node.getIndex() and
              ({" or ".join(filters)}) and node.getFunction() = f and
              trait = node.getTrait()
            select inputRole, f.getName(), functionAddress, nodeIndex, trait
            order by inputRole, functionAddress, nodeIndex, trait
        """
        for role, name, function_address, node_index, trait in _run_json_query(
            trait_query
        ):
            key = (str(role), str(name), str(function_address))
            traits.setdefault(key, {}).setdefault(int(node_index), set()).add(
                str(trait)
            )

    return {
        key: [
            {
                "instruction_index": str(operation.instruction_index),
                "instruction_address": operation.instruction_address,
                "instruction_op": operation.instruction_op,
                "expression_index": str(operation.root_index),
                "expression_address": operation.root_address,
                "expression_op": operation.root_op,
                "text": operation.text,
                "canonical": _canonical_structured_operation(
                    operation, nodes.get(key, {})
                ),
                "signals": _structured_operation_traits(
                    operation,
                    nodes.get(key, {}),
                    traits.get(key, {}),
                ),
            }
            for operation in sorted(
                by_root.values(),
                key=lambda item: (item.instruction_index, item.root_index),
            )
        ]
        for key, by_root in operations.items()
    }


def _format_structured_operation(operation: _StructuredOperationRecord) -> str:
    return (
        f"@{operation['instruction_address']} "
        f"[{operation['instruction_op']}/{operation['expression_op']}] "
        f"{operation['text']}"
    )


_STRUCTURED_LOCAL_FIELD = re.compile(r'"local":"(\d+)"')


def _structured_operation_key(
    operation: _StructuredOperationRecord, canonical: str
) -> str:
    return f"{operation['instruction_op']}\0{operation['expression_op']}\0{canonical}"


def _local_index_bijection(
    before_operations: list[_StructuredOperationRecord],
    after_operations: list[_StructuredOperationRecord],
) -> dict[str, str]:
    """Map before-side local indices onto the after-side ones they correspond to.

    A recompiled function keeps its operations but the decompiler renumbers the
    locals around any it had to add, so comparing the raw indices reports an
    operation that did not change as changed. Aligning first on operation shape
    alone yields pairs whose locals must correspond; the mapping read off those
    pairs is what lets the real comparison ignore renumbering without ignoring a
    genuinely different operand. Deriving the mapping instead of renumbering each
    side independently matters: independent renumbering diverges whenever the two
    sides introduce locals in a different order, which reported more changes than
    the raw indices did.
    """
    def erase(canonical: str) -> str:
        return _STRUCTURED_LOCAL_FIELD.sub('"local":"?"', canonical)

    shape_matcher = difflib.SequenceMatcher(
        None,
        [
            _structured_operation_key(operation, erase(operation["canonical"]))
            for operation in before_operations
        ],
        [
            _structured_operation_key(operation, erase(operation["canonical"]))
            for operation in after_operations
        ],
        autojunk=False,
    )
    votes: dict[str, dict[str, int]] = {}
    for tag, before_start, before_end, after_start, _ in shape_matcher.get_opcodes():
        if tag != "equal":
            continue
        # Only operations inside the equal block correspond. Reading past its end
        # pairs unrelated operations and lets their locals outvote the real
        # correspondence, which produced a mapping that aligned nothing.
        for offset in range(before_end - before_start):
            before_index = before_start + offset
            after_index = after_start + offset
            if after_index >= len(after_operations):
                break
            before_locals = _STRUCTURED_LOCAL_FIELD.findall(
                before_operations[before_index]["canonical"]
            )
            after_locals = _STRUCTURED_LOCAL_FIELD.findall(
                after_operations[after_index]["canonical"]
            )
            if len(before_locals) != len(after_locals):
                continue
            for before_local, after_local in zip(before_locals, after_locals):
                votes.setdefault(before_local, {})
                votes[before_local][after_local] = (
                    votes[before_local].get(after_local, 0) + 1
                )

    # Resolve to a one-to-one mapping. Two before-side locals claiming the same
    # after-side local would merge distinct operands, so the weaker claim keeps
    # its own index and stays comparable as itself.
    mapping: dict[str, str] = {}
    claimed: set[str] = set()
    for before_local, counts in sorted(
        votes.items(), key=lambda item: (-sum(item[1].values()), item[0])
    ):
        for after_local, _ in sorted(
            counts.items(), key=lambda item: (-item[1], item[0])
        ):
            if after_local not in claimed:
                mapping[before_local] = after_local
                claimed.add(after_local)
                break
    return mapping


def _canonical_tree_with_abstract_locals(
    canonical: str,
    *,
    side: Literal["before", "after"],
    before_to_after: dict[str, str],
    local_identities: dict[str, int],
) -> object:
    """Return a canonical tree whose local IDs are stable across functions."""
    if not canonical:
        return {}
    tree = json.loads(canonical)
    mapped_after = set(before_to_after.values())

    def visit(value: object) -> object:
        if isinstance(value, list):
            return [visit(item) for item in value]
        if not isinstance(value, dict):
            return value
        normalized: dict[str, object] = {}
        for key, item in value.items():
            if key != "local":
                normalized[key] = visit(item)
                continue
            raw_local = str(item)
            if side == "before" and raw_local in before_to_after:
                identity = f"shared:{before_to_after[raw_local]}"
            elif side == "after" and raw_local in mapped_after:
                identity = f"shared:{raw_local}"
            else:
                identity = f"{side}:{raw_local}"
            normalized[key] = local_identities.setdefault(
                identity, len(local_identities)
            )
        return normalized

    return visit(tree)


def _semantic_hunk_fingerprint(
    group: list[tuple[str, int, int, int, int]],
    before_operations: list[_StructuredOperationRecord],
    after_operations: list[_StructuredOperationRecord],
    before_to_after: dict[str, str],
) -> str:
    """Fingerprint changed canonical CTree operations without rendered text."""
    local_identities: dict[str, int] = {}
    payload: list[dict[str, object]] = []
    for tag, before_start, before_end, after_start, after_end in group:
        if tag == "equal":
            continue
        for side, operations, start, end in (
            ("before", before_operations, before_start, before_end),
            ("after", after_operations, after_start, after_end),
        ):
            for index in range(start, end):
                operation = operations[index]
                payload.append({
                    "side": side,
                    "instruction_op": operation["instruction_op"],
                    "expression_op": operation["expression_op"],
                    "tree": _canonical_tree_with_abstract_locals(
                        operation["canonical"],
                        side=cast(Literal["before", "after"], side),
                        before_to_after=before_to_after,
                        local_identities=local_identities,
                    ),
                })
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def _diff_structured_operations(
    before_operations: list[_StructuredOperationRecord],
    after_operations: list[_StructuredOperationRecord],
    *,
    context_lines: int,
    hunk_offset: int,
    hunk_limit: int,
    hunk_line_limit: int,
) -> tuple[list[dict], bool]:
    """Diff CTree operation roots while retaining source-side instruction addresses."""
    mapping = _local_index_bijection(before_operations, after_operations)
    before_keys = [
        _structured_operation_key(
            operation,
            _STRUCTURED_LOCAL_FIELD.sub(
                lambda match: f'"local":"{mapping.get(match.group(1), match.group(1))}"',
                operation["canonical"],
            ),
        )
        for operation in before_operations
    ]
    after_keys = [
        _structured_operation_key(operation, operation["canonical"])
        for operation in after_operations
    ]
    matcher = difflib.SequenceMatcher(None, before_keys, after_keys, autojunk=False)
    groups = list(matcher.get_grouped_opcodes(context_lines))
    selected_groups = groups[hunk_offset : hunk_offset + hunk_limit]
    hunks: list[dict] = []
    for group in selected_groups:
        lines: list[str] = []
        side_signals: dict[str, set[str]] = {"before": set(), "after": set()}
        side_operation_counts: dict[str, int] = {"before": 0, "after": 0}
        for tag, before_start, before_end, after_start, after_end in group:
            if tag == "equal":
                lines.extend(
                    f"both: {_format_structured_operation(before_operations[index])}"
                    for index in range(before_start, before_end)
                )
                continue
            lines.extend(
                f"before: {_format_structured_operation(before_operations[index])}"
                for index in range(before_start, before_end)
            )
            lines.extend(
                f"after: {_format_structured_operation(after_operations[index])}"
                for index in range(after_start, after_end)
            )
            for side, operations, start, end in (
                ("before", before_operations, before_start, before_end),
                ("after", after_operations, after_start, after_end),
            ):
                side_operation_counts[side] += end - start
                for index in range(start, end):
                    side_signals[side].update(operations[index]["signals"])
        truncated = len(lines) > hunk_line_limit
        hunks.append(
            {
                "before_start": group[0][1] + 1,
                "before_end": group[-1][2] + 1,
                "after_start": group[0][3] + 1,
                "after_end": group[-1][4] + 1,
                "lines": lines[:hunk_line_limit],
                "truncated": truncated,
                "semantic_fingerprint": _semantic_hunk_fingerprint(
                    group,
                    before_operations,
                    after_operations,
                    mapping,
                ),
                "selection_signals": [
                    {
                        "side": side,
                        "signals": sorted(side_signals[side]),
                        "operation_count": side_operation_counts[side],
                    }
                    for side in ("before", "after")
                    if side_operation_counts[side]
                ],
            }
        )
    return hunks, hunk_offset + len(selected_groups) < len(groups)


@mcp.tool()
def compare_function_evidence_batch(
    candidates: list[dict[str, str | float]],
    hunk_offset: int,
    hunk_limit: int,
    context_lines: int,
    hunk_line_limit: int,
) -> str:
    """Build compact paired evidence for a candidate batch.

    This deterministic collection tool retains full pseudocode in CodeQL and
    returns CTree-root hunks, graph/string deltas, analysis status,
    and stable references. It is intended for the orchestrator, not for LLM
    exploration.
    """
    if not candidates:
        return json.dumps({"status": "failure", "error": "candidates is empty"})
    if len(candidates) > MAX_BATCH_CANDIDATES:
        return json.dumps(
            {
                "status": "failure",
                "error": f"candidates exceeds maximum {MAX_BATCH_CANDIDATES}",
            }
        )
    if min(hunk_offset, hunk_limit, context_lines, hunk_line_limit) < 0:
        return json.dumps({"status": "failure", "error": "limits must be non-negative"})
    if hunk_limit == 0 or hunk_line_limit == 0:
        return json.dumps({"status": "failure", "error": "limits must be positive"})

    database_path = _configured_database_path()
    selectors: dict[InputRole, list[str]] = {"before": [], "after": []}
    for candidate in candidates:
        before_selector = str(candidate.get("before_function", ""))
        after_selector = str(candidate.get("after_function", ""))
        if before_selector:
            selectors["before"].append(before_selector)
        if after_selector:
            selectors["after"].append(after_selector)
    contexts = _query_function_context_batch(database_path, selectors)
    instruction_fingerprints = _query_instruction_fingerprints(selectors)
    structured_operations = _query_structured_operations(selectors)

    evidence: list[dict] = []
    for candidate in candidates:
        candidate_id = str(candidate["candidate_id"])
        before_selector = str(candidate.get("before_function", ""))
        after_selector = str(candidate.get("after_function", ""))
        if not before_selector and not after_selector:
            return json.dumps(
                {
                    "status": "failure",
                    "error": f"candidate {candidate_id!r} has no function selector",
                }
            )
        before_matches = _resolve_contexts(contexts["before"], before_selector)
        after_matches = _resolve_contexts(contexts["after"], after_selector)
        if len(before_matches) > 1 or len(after_matches) > 1:
            return json.dumps(
                {
                    "status": "failure",
                    "error": f"candidate {candidate_id!r} resolved ambiguously",
                }
            )
        before_context = before_matches[0] if before_matches else None
        after_context = after_matches[0] if after_matches else None
        if before_selector and before_context is None:
            return json.dumps(
                {
                    "status": "failure",
                    "error_code": "function_selector_not_found",
                    "role": "before",
                    "selector": before_selector,
                    "error": f"before selector not found: {before_selector}",
                }
            )
        if after_selector and after_context is None:
            return json.dumps(
                {
                    "status": "failure",
                    "error_code": "function_selector_not_found",
                    "role": "after",
                    "selector": after_selector,
                    "error": f"after selector not found: {after_selector}",
                }
            )

        before_digest = (
            instruction_fingerprints.get(
                ("before", before_context["name"], before_context["address"]), ""
            )
            if before_context
            else ""
        )
        after_digest = (
            instruction_fingerprints.get(
                ("after", after_context["name"], after_context["address"]), ""
            )
            if after_context
            else ""
        )
        before_side = _compact_side("before", before_context, before_digest)
        after_side = _compact_side("after", after_context, after_digest)
        before_code = before_context["decompiled_code"] if before_context else ""
        after_code = after_context["decompiled_code"] if after_context else ""
        before_structured_operations = (
            structured_operations.get(
                ("before", before_context["name"], before_context["address"]), []
            )
            if before_context
            else []
        )
        after_structured_operations = (
            structured_operations.get(
                ("after", after_context["name"], after_context["address"]), []
            )
            if after_context
            else []
        )
        structured_hunks, has_more_structured_hunks = _diff_structured_operations(
            before_structured_operations,
            after_structured_operations,
            context_lines=context_lines,
            hunk_offset=hunk_offset,
            hunk_limit=hunk_limit,
            hunk_line_limit=hunk_line_limit,
        )
        before_callers = (
            {entry["name"] for entry in before_context["callers"]} if before_context else set()
        )
        after_callers = (
            {entry["name"] for entry in after_context["callers"]} if after_context else set()
        )
        before_callees = (
            {entry["name"] for entry in before_context["callees"]} if before_context else set()
        )
        after_callees = (
            {entry["name"] for entry in after_context["callees"]} if after_context else set()
        )
        before_strings = (
            {entry["value"] for entry in before_context["strings"]} if before_context else set()
        )
        after_strings = (
            {entry["value"] for entry in after_context["strings"]} if after_context else set()
        )
        changed: list[str] = []
        if before_context is None or after_context is None:
            changed.append("function")
        if before_code != after_code:
            changed.append("pseudocode")
        if before_digest != after_digest:
            changed.append("assembly")
        if before_callers != after_callers or before_callees != after_callees:
            changed.append("call_graph")
        if before_strings != after_strings:
            changed.append("strings")
        before_status = before_side["analysis_status"] if before_side else []
        after_status = after_side["analysis_status"] if after_side else []
        if before_status != after_status:
            changed.append("analysis_status")

        evidence.append(
            {
                "candidate_id": candidate_id,
                "similarity": float(candidate.get("similarity", 0.0)),
                "confidence": float(candidate.get("confidence", 0.0)),
                "before": before_side,
                "after": after_side,
                "structured_diff_hunks": structured_hunks,
                "changed_evidence": changed,
                "added_callers": sorted(after_callers - before_callers)[:MAX_CONTEXT_ITEMS],
                "removed_callers": sorted(before_callers - after_callers)[:MAX_CONTEXT_ITEMS],
                "added_callees": sorted(after_callees - before_callees)[:MAX_CONTEXT_ITEMS],
                "removed_callees": sorted(before_callees - after_callees)[:MAX_CONTEXT_ITEMS],
                "added_strings": sorted(after_strings - before_strings)[:MAX_CONTEXT_ITEMS],
                "removed_strings": sorted(before_strings - after_strings)[:MAX_CONTEXT_ITEMS],
                "has_more_structured_diff_hunks": has_more_structured_hunks,
            }
        )
    return json.dumps({"status": "success", "candidates": evidence})


def _function_selector(variable: str, function_name_or_address: str) -> str:
    """Build a QL predicate from a validated address or escaped name."""
    if function_name_or_address.startswith("0x"):
        if re.fullmatch(r"0x[0-9a-fA-F]+", function_name_or_address) is None:
            raise ValueError("Invalid hexadecimal function address")
        significant_digits = function_name_or_address[2:].lstrip("0") or "0"
        address_pattern = f"^0x0*{significant_digits.lower()}$"
        return f"{variable}.getAddressStart().regexpMatch({json.dumps(address_pattern)})"
    return f"{variable}.getName() = {json.dumps(function_name_or_address)}"


def _function_filter(function_name_or_address: str) -> str:
    return _function_selector("f", function_name_or_address)


def _address_match(expression: str, address: str) -> str:
    """Return a QL predicate that compares a padded hexadecimal address value."""
    if re.fullmatch(r"0x[0-9a-fA-F]+", address) is None:
        raise ValueError(f"address must be hexadecimal, got {address!r}")
    significant_digits = address[2:].lstrip("0") or "0"
    pattern = f"^0x0*{significant_digits.lower()}$"
    return f"{expression}.regexpMatch({json.dumps(pattern)})"


def _function_or_instruction_selector(
    variable: str,
    function_name_or_address: str,
) -> str:
    """Select a function by identity or by an instruction it owns."""
    function_selector = _function_selector(variable, function_name_or_address)
    if not function_name_or_address.startswith("0x"):
        return function_selector
    significant_digits = function_name_or_address[2:].lstrip("0") or "0"
    address_pattern = f"^0x0*{significant_digits.lower()}$"
    return (
        f"({function_selector} or exists(Binary::Instruction selectedInstruction | "
        f"selectedInstruction.getFunction() = {variable} and "
        f"selectedInstruction.getAddress().regexpMatch({json.dumps(address_pattern)})))"
    )


def _build_function_context_batch_query(
    selectors: dict[InputRole, list[str]],
) -> str:
    filters = [
        "(input.getRole() = " + json.dumps(role) + " and " + _function_filter(selector) + ")"
        for role, role_selectors in selectors.items()
        for selector in sorted(set(role_selectors))
        if selector
    ]
    if not filters:
        raise ValueError("at least one function selector is required")
    return _build_function_context_query_from_filter(" or ".join(filters))


def _build_function_context_query_from_filter(input_filter: str) -> str:
    return f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f, string inputRole,
          string functionAddress, string kind, string value, string relatedAddress,
          string analysisStatus, string errorKind, string errorMessage,
          string provenanceName, string provenanceFamily, string provenanceVersion,
          string provenanceReason, string provenancePath, string provenanceSha256,
          string provenanceCommit, int provenanceConfidence
        where input.getFile() = f.getFile() and inputRole = input.getRole() and
          functionAddress = f.getAddressStart() and ({input_filter}) and (
          (
            (
              kind = "function" and value = "" and relatedAddress = "" and
                analysisStatus = "" and errorKind = "" and errorMessage = ""
              or exists(Binary::DecompiledCode d |
                d.getFunction() = f and kind = "decompiled_code" and
                value = d.getCode() and relatedAddress = "" and
                analysisStatus = "" and errorKind = "" and errorMessage = "")
              or exists(Binary::Call c |
                c.getCallee() = f and kind = "caller" and
                value = c.getCaller().getName() and
                relatedAddress = c.getCaller().getAddressStart() and
                analysisStatus = "" and errorKind = "" and errorMessage = "")
              or exists(Binary::Call c |
                c.getCaller() = f and kind = "callee" and
                value = c.getCallee().getName() and
                relatedAddress = c.getCallee().getAddressStart() and
                analysisStatus = "" and errorKind = "" and errorMessage = "")
              or exists(Binary::Instruction i, Binary::Operand o, Binary::String s |
                i.getFunction() = f and o.getInstruction() = i and
                o.getOperandAddress() = s.getStringAddress() and
                kind = "string" and value = s.getValue() and
                relatedAddress = s.getAddress() and analysisStatus = "" and
                errorKind = "" and errorMessage = "")
              or exists(Binary::FunctionAnalysisStatus s |
                s.getFunction() = f and kind = "analysis_status" and
                value = s.getStage() and relatedAddress = "" and
                analysisStatus = s.getStatus() and errorKind = s.getErrorKind() and
                errorMessage = s.getMessage())
            ) and provenanceName = "" and provenanceFamily = "" and
              provenanceVersion = "" and provenanceReason = "" and
              provenancePath = "" and provenanceSha256 = "" and
              provenanceCommit = "" and provenanceConfidence = -1
          )
          or exists(
            Binary::FlirtFunctionMatch match,
            Binary::FlirtSignatureApplication application
          |
            match.getFunction() = f and match.getApplication() = application and
            kind = "flirt_name" and value = "" and relatedAddress = "" and
            analysisStatus = "" and errorKind = "" and errorMessage = "" and
            provenanceName = match.getName() and
            provenanceFamily = application.getLibraryFamily() and
            provenanceVersion = application.getPackageVersion() and
            provenanceReason = application.getSelectionReason() and
            provenancePath = application.getSignaturePath() and
            provenanceSha256 = application.getSignatureSha256() and
            provenanceCommit = application.getRepositoryCommit() and
            provenanceConfidence = application.getConfidence()
          )
        )
        select inputRole, kind, f.getName(), functionAddress, value,
          relatedAddress, analysisStatus, errorKind, errorMessage,
          provenanceName, provenanceFamily, provenanceVersion, provenanceReason,
          provenancePath, provenanceSha256, provenanceCommit, provenanceConfidence
        order by inputRole, functionAddress, kind, relatedAddress, value
    """


def _query_function_context_batch(
    database_path: str,
    selectors: dict[InputRole, list[str]],
) -> dict[InputRole, list[dict]]:
    return _execute_function_context_query(
        database_path,
        _build_function_context_batch_query(selectors),
        tuple(selectors),
    )


def _execute_function_context_query(
    database_path: str,
    query: str,
    roles: tuple[InputRole, ...],
) -> dict[InputRole, list[dict]]:
    query_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ql", dir=_QL_LIB_DIR, delete=False
        ) as tmp:
            tmp.write(query)
            query_path = tmp.name

        result = _execute_query_json(database_path, query_path)
        if result.get("status") != "success":
            raise RuntimeError(result.get("error", "CodeQL context query failed"))

        contexts: dict[tuple[str, str, str], dict] = {}
        for row in result["tuples"]:
            (
                role,
                kind,
                name,
                address,
                value,
                related_address,
                analysis_status,
                error_kind,
                error_message,
                provenance_name,
                provenance_family,
                provenance_version,
                provenance_reason,
                provenance_path,
                provenance_sha256,
                provenance_commit,
                provenance_confidence,
            ) = row
            key = (role, name, address)
            context = contexts.setdefault(
                key,
                {
                    "name": name,
                    "address": address,
                    "decompiled_code": "",
                    "callers": [],
                    "callees": [],
                    "strings": [],
                    "analysis_status": [],
                    "name_provenance": {"source": "ida"},
                },
            )
            if kind == "decompiled_code":
                context["decompiled_code"] = value
            elif kind == "caller":
                context["callers"].append(
                    {
                        "name": value,
                        "address": related_address,
                    }
                )
            elif kind == "callee":
                context["callees"].append(
                    {
                        "name": value,
                        "address": related_address,
                    }
                )
            elif kind == "string":
                context["strings"].append(
                    {
                        "value": value,
                        "address": related_address,
                    }
                )
            elif kind == "analysis_status":
                context["analysis_status"].append(
                    {
                        "stage": value,
                        "status": analysis_status,
                        "error_kind": error_kind,
                        "message": error_message,
                    }
                )
            elif kind == "flirt_name":
                context["name_provenance"] = {
                    "source": "custom_flirt",
                    "name": provenance_name,
                    "library_family": provenance_family,
                    "package_version": provenance_version,
                    "selection_reason": provenance_reason,
                    "confidence": provenance_confidence,
                    "signature_path": provenance_path,
                    "signature_sha256": provenance_sha256,
                    "repository_commit": provenance_commit,
                }
        return {
            role: [
                context
                for (context_role, _, _), context in contexts.items()
                if context_role == role
            ]
            for role in roles
        }
    finally:
        if query_path and os.path.exists(query_path):
            os.unlink(query_path)


def _resolve_contexts(contexts: list[dict], selector: str) -> list[dict]:
    if not selector:
        return []
    if selector.startswith("0x"):
        expected = int(selector, 16)
        return [context for context in contexts if int(context["address"], 16) == expected]
    return [context for context in contexts if context["name"] == selector]


QUERY_CACHE_LIMIT = 512
"""Distinct queries whose answers are retained per database."""

_QUERY_CACHE: OrderedDict[str, list[list]] = OrderedDict()
_QUERY_CACHE_IDENTITY: tuple[str, int, int] | None = None
_QUERY_CACHE_LOCK = threading.Lock()


def _cached_query_tuples(query: str) -> list[list] | None:
    """Return a retained answer for this query against the current database.

    The database is built before analysis and never written during it, so one query
    text has one answer for as long as that database is mounted. A candidate is
    investigated over several rounds and each round asks its own questions, which means
    the same function's pseudocode is fetched repeatedly — 35 of 70 distinct argument
    sets repeated in one measured candidate, some six times — and every repeat is a
    fresh CodeQL evaluation.

    Caching here rather than in the agent framework is deliberate: an agent's cache is
    scoped to an agent, and the framework hands each copy of an agent a fresh one by
    design, so it cannot span the rounds where the repeats happen. Deterministic
    pipeline calls reach this path too.
    """
    global _QUERY_CACHE_IDENTITY
    identity = _database_identity()
    with _QUERY_CACHE_LOCK:
        if identity != _QUERY_CACHE_IDENTITY:
            _QUERY_CACHE.clear()
            _QUERY_CACHE_IDENTITY = identity
            return None
        tuples = _QUERY_CACHE.get(query)
        if tuples is None:
            return None
        _QUERY_CACHE.move_to_end(query)
        return [list(row) for row in tuples]


def _retain_query_tuples(query: str, tuples: list[list]) -> None:
    with _QUERY_CACHE_LOCK:
        if _database_identity() != _QUERY_CACHE_IDENTITY:
            return
        _QUERY_CACHE[query] = [list(row) for row in tuples]
        _QUERY_CACHE.move_to_end(query)
        while len(_QUERY_CACHE) > QUERY_CACHE_LIMIT:
            _QUERY_CACHE.popitem(last=False)


def _run_json_query(query: str) -> list[list]:
    retained = _cached_query_tuples(query)
    if retained is not None:
        return retained
    query_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ql", dir=_QL_LIB_DIR, delete=False
        ) as tmp:
            tmp.write(query)
            query_path = tmp.name
        result = _execute_query_json(_configured_database_path(), query_path)
        if result.get("status") != "success":
            raise RuntimeError(result.get("error", "CodeQL query failed"))
        tuples = cast(list[list], result["tuples"])
        _retain_query_tuples(query, tuples)
        return tuples
    finally:
        if query_path and os.path.exists(query_path):
            os.unlink(query_path)


def _parse_address(address: str) -> int:
    """Parse a canonical hexadecimal virtual address."""
    if re.fullmatch(r"0x[0-9a-fA-F]+", address) is None:
        raise ValueError(f"address must be hexadecimal, got {address!r}")
    return int(address, 16)


def _resolve_address_selector(role: InputRole, selector: str) -> int:
    """Resolve a hexadecimal address or an extracted symbol for one input role."""
    if re.fullmatch(r"0x[0-9a-fA-F]+", selector) is not None:
        return int(selector, 16)
    rows = _run_json_query(f"""
        import Binary
        from Binary::BinaryInput input, string resolvedAddress
        where input.getRole() = {json.dumps(role)} and (
          exists(Binary::Name name |
            input.getFile() = name.getFile() and
            name.getValue() = {json.dumps(selector)} and
            resolvedAddress = name.getAddress()
          )
          or
          exists(Binary::ObjectExpression object |
            input.getFile() = object.getFunction().getFile() and
            object.getName() = {json.dumps(selector)} and
            resolvedAddress = object.getTargetAddress().getValue()
          )
        )
        select resolvedAddress
        order by resolvedAddress
    """)
    if len(rows) != 1:
        raise RuntimeError(
            f"address selector {selector!r} resolved to {len(rows)} addresses for role {role!r}"
        )
    return _parse_address(str(rows[0][0]))


def _resolve_archived_binary(role: InputRole) -> tuple[Path, str]:
    """Resolve the one archived input binary associated with a comparison role."""
    query = f"""
        import Binary
        from Binary::BinaryInput input
        where input.getRole() = {json.dumps(role)}
        select input.getFile().getName()
    """
    rows = _run_json_query(query)
    if len(rows) != 1:
        raise RuntimeError(f"role {role!r} resolved to {len(rows)} binary inputs")
    logical_name = str(rows[0][0])
    relative = Path(logical_name)
    if relative.is_absolute() or ".." in relative.parts:
        raise RuntimeError(f"unsafe binary input path: {logical_name!r}")
    role_relative = Path(*relative.parts[1:]) if relative.parts[:1] == (role,) else relative
    output_root = Path(os.environ.get("VDENTIFY_OUTPUT_ROOT", "/data/output")).resolve()
    archive_root = (output_root / "inputs" / role / "source-archive").resolve()
    binary_path = (archive_root / role_relative).resolve()
    try:
        binary_path.relative_to(archive_root)
    except ValueError as error:
        raise RuntimeError(f"binary input path escapes archive: {logical_name!r}") from error
    if not binary_path.is_file():
        raise RuntimeError(f"archived binary does not exist: {binary_path}")
    return binary_path, logical_name


def _memory_ascii(content: bytes) -> str:
    return "".join(chr(byte) if 32 <= byte < 127 else "." for byte in content)


def _terminated_string(content: bytes) -> str:
    prefix = content.split(b"\0", 1)[0]
    if not prefix or any(byte < 32 or byte >= 127 for byte in prefix):
        return ""
    return prefix.decode("ascii")


def _database_identity() -> tuple[str, int, int]:
    root = Path(os.environ.get("VDENTIFY_OUTPUT_ROOT", "/data/output")).resolve()
    marker = root / "codeql-db" / "codeql-database.yml"
    if not marker.is_file():
        return str(root), 0, 0
    stat = marker.stat()
    return str(root), stat.st_mtime_ns, stat.st_size


def _file_identity(path: Path) -> tuple[int, int, int]:
    stat = path.stat()
    return stat.st_ino, stat.st_mtime_ns, stat.st_size


def _load_memory_segments(role: InputRole) -> tuple[_MemorySegment, ...]:
    rows = _run_json_query(f"""
        import Binary
        from Binary::BinaryInput input, Binary::Segment segment, string segmentStart
        where input.getRole() = {json.dumps(role)} and
          input.getFile() = segment.getFile() and
          segmentStart = segment.getAddressStart()
        select segment.getName(), segmentStart, segment.getAddressEnd(),
          segment.getPermissions()
        order by segmentStart
    """)
    return tuple(
        _MemorySegment(
            name=str(row[0]),
            start=int(str(row[1]), 16),
            end=int(str(row[2]), 16),
            permissions=row[3],
        )
        for row in rows
    )


def _memory_image(role: InputRole) -> _BinaryMemoryImage:
    database_identity = _database_identity()
    with _BINARY_IMAGE_CACHE_LOCK:
        cached = _BINARY_IMAGE_CACHE.get(role)
        if (
            cached is not None
            and cached.database_identity == database_identity
            and cached.path.is_file()
            and cached.file_identity == _file_identity(cached.path)
        ):
            return cached

        binary_path, logical_name = _resolve_archived_binary(role)
        import lief  # type: ignore[import-not-found]

        parsed_binary = lief.parse(binary_path)
        if parsed_binary is None:
            raise RuntimeError(f"LIEF could not parse {logical_name}")
        binary = cast(_LiefBinary, parsed_binary)
        image = _BinaryMemoryImage(
            path=binary_path,
            logical_name=logical_name,
            file_identity=_file_identity(binary_path),
            database_identity=database_identity,
            binary=binary,
            segments=_load_memory_segments(role),
        )
        _BINARY_IMAGE_CACHE[role] = image
        return image


def _read_image(image: _BinaryMemoryImage, address: int, length: int) -> tuple[bytes, bool]:
    key = (address, length)
    with image.lock:
        if content := image.reads.get(key):
            image.reads.move_to_end(key)
            return content, True
        content = bytes(image.binary.get_content_from_virtual_address(address, length))
        if len(content) != length:
            raise RuntimeError(f"requested {length} bytes but only {len(content)} are mapped")
        image.reads[key] = content
        if len(image.reads) > MAX_MEMORY_READ_CACHE_ENTRIES:
            image.reads.popitem(last=False)
        return content, False


def _clear_memory_image_cache() -> None:
    """Clear process-local binary images; used by tests and database rotation."""
    with _BINARY_IMAGE_CACHE_LOCK:
        _BINARY_IMAGE_CACHE.clear()


@mcp.tool()
def read_memory(role: InputRole, address: str, length: int) -> str:
    """Read a bounded virtual-memory range by address or extracted symbol.

    This tool reads on demand and does not store raw segment bytes in CodeQL.
    It supports the executable formats parsed by LIEF and returns hexadecimal,
    ASCII, and NUL-terminated string interpretations.
    """
    if length < 1 or length > MAX_MEMORY_READ_BYTES:
        return json.dumps(
            {
                "status": "failure",
                "error": f"length must be between 1 and {MAX_MEMORY_READ_BYTES}",
            }
        )
    try:
        virtual_address = _resolve_address_selector(role, address)
        image = _memory_image(role)
        content, cached = _read_image(image, virtual_address, length)
        segment_info = next(
            (
                segment
                for segment in image.segments
                if segment.start <= virtual_address < segment.end
            ),
            None,
        )
        segment = (
            {
                "name": segment_info.name,
                "start": f"0x{segment_info.start:016x}",
                "end": f"0x{segment_info.end:016x}",
                "permissions": segment_info.permissions,
            }
            if segment_info is not None
            else None
        )
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "binary": image.logical_name,
                "selector": address,
                "address": f"0x{virtual_address:016x}",
                "length": length,
                "cached": cached,
                "segment": segment,
                "hex": content.hex(),
                "ascii": _memory_ascii(content),
                "string": _terminated_string(content),
            }
        )
    except Exception as error:
        logger.error("read_memory failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def get_address_references(
    role: InputRole,
    address: str,
    offset: int | None = None,
    limit: int | None = None,
) -> str:
    """Return IR references to a hexadecimal address or extracted symbol."""
    page = _resolve_pagination(offset, limit)
    if page is None:
        return _INVALID_PAGINATION
    offset, limit = page
    try:
        canonical = f"0x{_resolve_address_selector(role, address):016x}"
        query = f"""
            import Binary
            from Binary::BinaryInput input, string kind, Binary::Function function,
              string functionAddress, string siteAddress, int itemIndex, string text
            where input.getRole() = {json.dumps(role)} and
              input.getFile() = function.getFile() and
              functionAddress = function.getAddressStart() and (
                exists(Binary::Operand operand |
                  operand.getInstruction().getFunction() = function and
                  operand.getAddressOp() = {json.dumps(canonical)} and
                  kind = "assembly_operand" and
                  siteAddress = operand.getInstruction().getAddress() and
                  itemIndex = operand.getIndex() and text = operand.getFormatted())
                or
                exists(Binary::ObjectExpression expression |
                  expression.getFunction() = function and
                  expression.getTargetAddress().getValue() = {json.dumps(canonical)} and
                  kind = "pseudocode_object" and siteAddress = expression.getAddress() and
                  itemIndex = expression.getIndex() and text = expression.getText())
                or
                exists(Binary::MicrocodeAddressOperand operand |
                  operand.getInstruction().getFunction() = function and
                  operand.getTargetAddress().getValue() = {json.dumps(canonical)} and
                  kind = "microcode_address" and
                  siteAddress = operand.getInstruction().getAddress() and
                  itemIndex = operand.getInstruction().getIndex() and
                  text = operand.getInstruction().getText())
                or
                exists(Binary::MicrocodeKeyInstruction instruction |
                  instruction.getFunction() = function and instruction.isCall() and
                  instruction.getTargetAddress().getValue() = {json.dumps(canonical)} and
                  kind = "microcode_call_target" and
                  siteAddress = instruction.getAddress() and
                  itemIndex = instruction.getInstructionIndex() and
                  text = instruction.getText())
              )
            select kind, function.getName(), functionAddress, siteAddress,
              itemIndex, text
            order by kind, functionAddress, siteAddress, itemIndex
        """
        rows = _run_json_query(query)
        page_rows = rows[offset : offset + limit]
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "selector": address,
                "address": canonical,
                "offset": offset,
                "total": len(rows),
                "has_more": offset + len(page_rows) < len(rows),
                "references": [
                    {
                        "kind": row[0],
                        "function_name": row[1],
                        "function_address": row[2],
                        "site_address": row[3],
                        "item_index": row[4],
                        "text": row[5],
                    }
                    for row in page_rows
                ],
            }
        )
    except Exception as error:
        logger.error("get_address_references failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def get_microcode_slice(
    role: InputRole,
    function_name_or_address: str,
    offset: int | None = None,
    limit: int | None = None,
    start_address: str | None = None,
) -> str:
    """Return bounded top-level Hex-Rays microcode instructions for one function."""
    page = _resolve_pagination(offset, limit)
    if page is None:
        return _INVALID_PAGINATION
    offset, limit = page
    try:
        address_filter = (
            f"instruction.getAddress() >= "
            f"{json.dumps(f'0x{_parse_address(start_address):016x}')} and"
            if start_address
            else ""
        )
    except ValueError as error:
        return json.dumps({"status": "failure", "error": str(error)})
    summary_query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::FunctionAnalysisStatus status, string digest, string maturity,
          int blockCount, int instructionCount, string detail
        where input.getRole() = {json.dumps(role)} and input.getFile() = f.getFile() and
          {_function_filter(function_name_or_address)} and
          status.getFunction() = f and status.getStage() = "microcode" and (
            exists(Binary::FunctionMicrocodeSummary summary |
              summary.getFunction() = f and digest = summary.getDigest() and
              maturity = summary.getMaturity() and
              blockCount = summary.getBlockCount() and
              instructionCount = summary.getInstructionCount() and (
                summary.hasDetails() and detail = "full"
                or
                not summary.hasDetails() and detail = "top_level"
              )
            )
            or
            status.failed() and digest = "" and maturity = "" and
              blockCount = 0 and instructionCount = 0 and detail = "unavailable"
          )
        select f.getName(), f.getAddressStart(), status.getStatus(),
          status.getErrorKind(), status.getMessage(), digest, maturity,
          blockCount, instructionCount, detail
    """
    detail_query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::MicrocodeInstruction instruction, int blockSerial,
          int instructionIndex, string instructionAddress, string opcode, string text
        where input.getRole() = {json.dumps(role)} and input.getFile() = f.getFile() and
          {_function_filter(function_name_or_address)} and
          instruction.getFunction() = f and
          Binary::topLevelMicrocodeInstruction(instruction) and
          {address_filter}
          blockSerial = instruction.getBlock().getSerial() and
          instructionIndex = instruction.getIndex() and
          instructionAddress = instruction.getAddress() and
          opcode = instruction.getOpcode() and text = instruction.getText()
        select f.getName(), f.getAddressStart(), blockSerial, instructionIndex,
          instructionAddress, opcode, text
        order by blockSerial, instructionIndex
    """
    try:
        summary_rows = _run_json_query(summary_query)
        rows = (
            _run_json_query(detail_query)
            if summary_rows and summary_rows[0][9] != "unavailable"
            else []
        )
        identities = {(str(row[0]), str(row[1])) for row in [*summary_rows, *rows]}
        if len(identities) > 1:
            raise RuntimeError(f"selector {function_name_or_address!r} resolved ambiguously")
        page_rows = rows[offset : offset + limit]
        function_name, function_address = identities.pop() if identities else ("", "")
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "function_name": function_name,
                "function_address": function_address,
                "offset": offset,
                "start_address": start_address,
                "total": len(rows),
                "has_more": offset + len(page_rows) < len(rows),
                "microcode": (
                    {
                        "status": summary_rows[0][2],
                        "error_kind": summary_rows[0][3],
                        "message": summary_rows[0][4],
                        "digest": summary_rows[0][5],
                        "maturity": summary_rows[0][6],
                        "block_count": summary_rows[0][7],
                        "instruction_count": summary_rows[0][8],
                        "detail": summary_rows[0][9],
                    }
                    if summary_rows
                    else None
                ),
                "instructions": [
                    {
                        "block": row[2],
                        "index": row[3],
                        "address": row[4],
                        "opcode": row[5],
                        "text": row[6],
                    }
                    for row in page_rows
                ],
            }
        )
    except Exception as error:
        logger.error("get_microcode_slice failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


def _query_assembly(role: InputRole, selector: str) -> tuple[str, str, list[dict]]:
    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::Instruction instruction, string functionName, string functionAddress,
          string instructionAddress, string mnemonic, int operandIndex, string operand
        where input.getRole() = {json.dumps(role)} and
          input.getFile() = f.getFile() and {_function_filter(selector)} and
          functionName = f.getName() and functionAddress = f.getAddressStart() and
          instructionAddress = instruction.getAddress() and mnemonic = instruction.getMnemonic() and
          instruction.getFunction() = f and (
            operandIndex = -1 and operand = ""
            or exists(Binary::Operand op |
              op.getInstruction() = instruction and operandIndex = op.getIndex() and (
                exists(Binary::Function target |
                  target = op.getTargetFunction() and
                  operand = "function:" + target.getName())
                or not exists(Binary::Function target |
                    target = op.getTargetFunction()) and
                  exists(Binary::String stringTarget |
                    stringTarget.getStringAddress() = op.getOperandAddress() and
                    operand = "string:" + stringTarget.getValue())
                or not exists(Binary::Function target |
                    target = op.getTargetFunction()) and
                  not exists(Binary::String stringTarget |
                    stringTarget.getStringAddress() = op.getOperandAddress()) and
                  exists(Binary::Name namedTarget |
                    namedTarget.getNameAddress() = op.getOperandAddress() and
                    operand = "name:" + namedTarget.getValue())
                or not exists(Binary::Function target |
                    target = op.getTargetFunction()) and
                  not exists(Binary::String stringTarget |
                    stringTarget.getStringAddress() = op.getOperandAddress()) and
                  not exists(Binary::Name namedTarget |
                    namedTarget.getNameAddress() = op.getOperandAddress()) and
                  operand = op.getFormatted()
              ))
          )
        select functionName, functionAddress, instructionAddress, mnemonic,
          operandIndex, operand
        order by instructionAddress, operandIndex
    """
    rows = _run_json_query(query)
    identities = {(str(row[0]), str(row[1])) for row in rows}
    if len(identities) != 1:
        raise RuntimeError(f"selector {selector!r} resolved to {len(identities)} functions")
    function_name, function_address = identities.pop()
    instructions: list[dict] = []
    current_address = ""
    for row in rows:
        instruction_address = str(row[2])
        if instruction_address != current_address:
            instructions.append(
                {
                    "address": instruction_address,
                    "mnemonic": row[3],
                    "operands": [],
                }
            )
            current_address = instruction_address
        if int(row[4]) >= 0:
            instructions[-1]["operands"].append(str(row[5]))
    return function_name, function_address, instructions


# Hunks are returned whole, so the bound goes on how many a single call may ask
# for; hunk_offset still reaches the rest.
_ASSEMBLY_DIFF_HUNK_LIMIT = 20


def _assembly_line(instruction: dict, include_address: bool) -> str:
    operands = ", ".join(instruction["operands"])
    body = instruction["mnemonic"] + (f" {operands}" if operands else "")
    return f"{instruction['address']}: {body}" if include_address else body


@mcp.tool()
def get_assembly_diff(
    before_function: str,
    after_function: str,
    context_lines: int,
    hunk_limit: int,
    hunk_offset: int,
) -> str:
    """Return paginated assembly hunks for one paired function on demand."""
    if context_lines < 0 or context_lines > 20:
        return json.dumps({"status": "failure", "error": "invalid context_lines"})
    # Bound the request instead of the response. Hunks are never truncated once
    # selected, because a machine-level diff missing the instruction that changed
    # reads as evidence of no change. Capping how many may be asked for keeps a
    # single call bounded while `hunk_offset` still reaches every hunk: one
    # measured call returned 6156 instructions in a 698 KB payload, which on its
    # own accounted for most of a context_too_large failure.
    if hunk_limit < 1 or hunk_limit > _ASSEMBLY_DIFF_HUNK_LIMIT:
        return json.dumps({
            "status": "failure",
            "error": (
                f"invalid hunk_limit; request between 1 and "
                f"{_ASSEMBLY_DIFF_HUNK_LIMIT} hunks and page with hunk_offset"
            ),
        })
    if hunk_offset < 0:
        return json.dumps({"status": "failure", "error": "invalid hunk_offset"})
    try:
        before_name, before_address, before_instructions = _query_assembly(
            "before", before_function
        )
        after_name, after_address, after_instructions = _query_assembly("after", after_function)
        before_normalized = [
            _assembly_line(instruction, include_address=False)
            for instruction in before_instructions
        ]
        after_normalized = [
            _assembly_line(instruction, include_address=False) for instruction in after_instructions
        ]
        matcher = difflib.SequenceMatcher(None, before_normalized, after_normalized)
        groups = list(matcher.get_grouped_opcodes(context_lines))
        selected_groups = groups[hunk_offset : hunk_offset + hunk_limit]
        hunks = []
        for group in selected_groups:
            # Emit one labelled text line per instruction, in diff order, rather
            # than a JSON object per instruction split across separate before and
            # after arrays. The object form spent ~113 bytes to carry a ~30
            # character instruction, and listing the sides separately made the
            # reader re-align them; interleaving keeps a changed pair adjacent.
            lines: list[str] = []
            for tag, before_start, before_end, after_start, after_end in group:
                if tag == "equal":
                    lines.extend(
                        f"both: {_assembly_line(before_instructions[index], True)}"
                        for index in range(before_start, before_end)
                    )
                    continue
                lines.extend(
                    f"before: {_assembly_line(before_instructions[index], True)}"
                    for index in range(before_start, before_end)
                )
                lines.extend(
                    f"after: {_assembly_line(after_instructions[index], True)}"
                    for index in range(after_start, after_end)
                )
            hunks.append(
                {
                    "before_start": group[0][1],
                    "before_end": group[-1][2],
                    "after_start": group[0][3],
                    "after_end": group[-1][4],
                    "lines": lines,
                }
            )
        return json.dumps(
            {
                "status": "success",
                "before": {"name": before_name, "address": before_address},
                "after": {"name": after_name, "address": after_address},
                "before_instruction_count": len(before_instructions),
                "after_instruction_count": len(after_instructions),
                "hunk_offset": hunk_offset,
                "total_hunks": len(groups),
                "hunks": hunks,
                "has_more": hunk_offset + len(selected_groups) < len(groups),
            }
        )
    except Exception as error:
        logger.error("get_assembly_diff failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


def _selector_failure(
    role: InputRole,
    selector: str,
    rows: list[list],
) -> dict[str, object]:
    """Describe a function selector that named no function, or more than one.

    The two are different problems with different answers, and the analyst is told
    tool failures carry a reason and remediation. Returning only a count left it with
    a dead end and no next step, which it can only respond to by guessing again.
    """
    if not rows:
        return {
            "status": "failure",
            "role": role,
            "error": f"selector {selector!r} names no function in the {role} binary",
            "remediation": [
                (
                    "Check the role: a function present on one side may be absent or "
                    "renamed on the other."
                ),
                (
                    "Use the identity from the candidate scope or from a caller or "
                    "callee listing rather than a name inferred from context."
                ),
                "Select by 0x address when the name is uncertain.",
            ],
        }
    return {
        "status": "failure",
        "role": role,
        "error": (
            f"selector {selector!r} names {len(rows)} functions in the {role} binary"
        ),
        "candidates": [
            {"function_name": row[0], "function_address": row[1]} for row in rows[:20]
        ],
        "remediation": [
            "Select one of the listed identities by its 0x address.",
        ],
    }


@mcp.tool()
def get_pseudocode(
    role: InputRole,
    function_name_or_address: str,
) -> str:
    """Return the complete numbered pseudocode for one function."""
    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f, Binary::DecompiledCode d
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_or_instruction_selector("f", function_name_or_address)} and
          d.getFunction() = f
        select f.getName(), f.getAddressStart(), d.getCode()
    """
    try:
        rows = _run_json_query(query)
        if len(rows) != 1:
            return json.dumps(_selector_failure(role, function_name_or_address, rows))
        name, address, code = rows[0]
        if function_name_or_address.startswith("0x"):
            requested_address = int(function_name_or_address, 16)
            resolved_by = (
                "function_entry"
                if requested_address == int(str(address), 16)
                else "instruction_address"
            )
        else:
            resolved_by = "function_name"
        lines = code.splitlines()
        numbered_code = "\n".join(
            f"{index + 1}\t{text}" for index, text in enumerate(lines)
        )
        content_digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "resolved_by": resolved_by,
                "function_name": name,
                "function_address": address,
                "line_count": len(lines),
                "content_digest": content_digest,
                "code": numbered_code,
            }
        )
    except Exception as error:
        logger.error("get_pseudocode failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def get_function_types(
    role: InputRole,
    function_name_or_address: str,
    offset: int | None = None,
    limit: int | None = None,
) -> str:
    """Return the declared return type, parameter positions, and local-variable storage.

    ``index`` is the decompiler's local-variable number, which orders arguments and
    locals together and is not a parameter position. ``argument_position`` is the
    argument's position among the arguments, and is null for a local.

    This establishes declared type, width, and storage only. It does not establish
    that a value is externally influenced, which structure field a pointer refers to,
    what owns an object, how long it stays valid, or what aliases it.
    """
    page = _resolve_pagination(offset, limit)
    if page is None:
        return _INVALID_PAGINATION
    offset, limit = page
    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f, string kind,
          int index, string name, string spelling, int width,
          string variableKind, string locationKind, int argumentPosition
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_filter(function_name_or_address)} and (
            exists(Binary::FunctionType ft |
              ft = Binary::TypeModel::getFunctionType(f) and
              kind = "return" and index = -1 and name = "" and
              spelling = ft.getReturnType().getSpelling() and width = 0 and
              variableKind = "" and locationKind = "" and argumentPosition = -1)
            or
            exists(Binary::LocalVariable variable |
              variable.getFunction() = f and kind = "variable" and
              index = variable.getIndex() and name = variable.getName() and
              spelling = variable.getType().getSpelling() and
              width = variable.getWidth() and
              variableKind = variable.getKind() and
              locationKind = variable.getLocationKind() and
              (
                argumentPosition = variable.getArgumentIndex()
                or
                not exists(variable.getArgumentIndex()) and argumentPosition = -1
              ))
          )
        select f.getName(), f.getAddressStart(), kind, index, name, spelling,
          width, variableKind, locationKind, argumentPosition
        order by kind, index
    """
    try:
        rows = _run_json_query(query)
        page_rows = rows[offset : offset + limit]
        entries = [
            {
                "kind": row[2],
                "index": row[3],
                "name": row[4],
                "type": row[5],
                "width": row[6],
                "variable_kind": row[7],
                "argument_position": row[9] if row[9] >= 0 else None,
                "location_kind": row[8],
            }
            for row in page_rows
        ]
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "function_name": rows[0][0] if rows else "",
                "function_address": rows[0][1] if rows else "",
                "offset": offset,
                "total": len(rows),
                "has_more": offset + len(page_rows) < len(rows),
                "index_meaning": "decompiler local-variable number, not a parameter position",
                "entries": entries,
            }
        )
    except Exception as error:
        logger.error("get_function_types failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


@dataclass(frozen=True)
class _MicrocodeDetail:
    """Whether one function's extracted microcode carries per-operand details."""

    function_name: str
    function_address: str
    level: str
    reason: str


_MICROCODE_DETAIL_STATUS = {
    "missing": "unavailable",
    "unavailable": "unavailable",
    "top_level": "unsupported",
}


def _microcode_operand_detail(
    role: InputRole,
    function_name_or_address: str,
) -> _MicrocodeDetail:
    """Resolve the selected function and the detail level of its microcode.

    Def-use edges exist only where operand details were extracted, so both def-use
    tools gate on this before querying edges. ``level`` is ``full`` when operands are
    available, ``top_level`` when only instruction summaries were kept,
    ``unavailable`` when microcode generation failed, and ``missing`` when no status
    was recorded for the function at all.
    """
    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::FunctionAnalysisStatus status, string detail
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_filter(function_name_or_address)} and
          status.getFunction() = f and status.getStage() = "microcode" and (
            exists(Binary::FunctionMicrocodeSummary summary |
              summary.getFunction() = f and (
                summary.hasDetails() and detail = "full"
                or
                not summary.hasDetails() and detail = "top_level"
              )
            )
            or status.failed() and detail = "unavailable"
          )
        select f.getName(), f.getAddressStart(), status.getStatus(),
          status.getErrorKind(), status.getMessage(), detail
    """
    rows = _run_json_query(query)
    if not rows:
        return _MicrocodeDetail(
            "", "", "missing",
            "microcode status is missing for the selected function",
        )
    identities = {(str(row[0]), str(row[1])) for row in rows}
    if len(identities) != 1:
        raise RuntimeError(f"selector {function_name_or_address!r} resolved ambiguously")
    function_name, function_address = identities.pop()
    status = rows[0]
    if status[5] == "unavailable":
        return _MicrocodeDetail(
            function_name, function_address, "unavailable",
            status[4] or status[3] or "microcode generation failed",
        )
    if status[5] != "full":
        return _MicrocodeDetail(
            function_name, function_address, "top_level",
            "full microcode operand details were not extracted",
        )
    return _MicrocodeDetail(function_name, function_address, "full", "")


@mcp.tool()
def check_local_microcode_def_use(
    role: InputRole,
    function_name_or_address: str,
    source_instruction_address: str = "",
    sink_instruction_address: str = "",
) -> str:
    """Check one direct same-block microcode def-use relation.

    The source and sink are instruction addresses from the selected function. A
    successful result proves the returned local def-use edge and nothing beyond it:
    not a cross-block chain, not an interprocedural path, not a memory alias, not a
    field relationship, and not an argument reaching a callee parameter. An empty
    result does not establish that no longer or cross-block flow exists.

    Use list_local_def_use_edges to find endpoint pairs that exist before checking one.
    """
    if not source_instruction_address or not sink_instruction_address:
        return json.dumps(
            {
                "status": "needs_endpoints",
                "role": role,
                "function_name": "",
                "function_address": "",
                "reason": (
                    "check_local_microcode_def_use requires source_instruction_address and "
                    "sink_instruction_address from the selected function"
                ),
                "remediation": [
                    (
                        "Call list_local_def_use_edges on this function to see which "
                        "instruction pairs are connected, then check one of them."
                    ),
                    "Do not infer value flow from call adjacency alone.",
                ],
                "edges": [],
            }
        )
    try:
        _parse_address(source_instruction_address)
        _parse_address(sink_instruction_address)
    except ValueError as error:
        return json.dumps(
            {
                "status": "invalid_request",
                "role": role,
                "function_name": "",
                "function_address": "",
                "reason": str(error),
                "remediation": [
                    "Use hexadecimal instruction addresses such as 0x401000.",
                ],
                "edges": [],
            }
        )
    flow_query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::MicrocodeDefUseEdge edge,
          Binary::MicrocodeOperand source, Binary::MicrocodeOperand sink,
          int edgeIndex,
          int sourceOperandIndex, string sourceRole, string sourceType, int sourceSize,
          string sourceText, int sourceBlock, int sourceInstructionIndex,
          string sourceOpcode, string sourceInstructionText,
          int sinkOperandIndex, string sinkRole, string sinkType, int sinkSize,
          string sinkText, int sinkBlock, int sinkInstructionIndex,
          string sinkOpcode, string sinkInstructionText,
          string storageKind, string storageKey, string provenance
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_filter(function_name_or_address)} and
          edge.getFunction() = f and
          edgeIndex = edge.getIndex() and
          source = edge.getDefinition() and sink = edge.getUse() and
          {_address_match("source.getInstruction().getAddress()", source_instruction_address)} and
          {_address_match("sink.getInstruction().getAddress()", sink_instruction_address)} and
          sourceOperandIndex = source.getIndex() and sourceRole = source.getRole() and
          sourceType = source.getType() and sourceSize = source.getSize() and
          sourceText = source.getOperand() and
          sourceBlock = source.getInstruction().getBlock().getSerial() and
          sourceInstructionIndex = source.getInstruction().getIndex() and
          sourceOpcode = source.getInstruction().getOpcode() and
          sourceInstructionText = source.getInstruction().getText() and
          sinkOperandIndex = sink.getIndex() and sinkRole = sink.getRole() and
          sinkType = sink.getType() and sinkSize = sink.getSize() and
          sinkText = sink.getOperand() and
          sinkBlock = sink.getInstruction().getBlock().getSerial() and
          sinkInstructionIndex = sink.getInstruction().getIndex() and
          sinkOpcode = sink.getInstruction().getOpcode() and
          sinkInstructionText = sink.getInstruction().getText() and
          storageKind = edge.getStorageKind() and
          storageKey = edge.getStorageKey() and
          provenance = edge.getProvenance()
        select f.getName(), f.getAddressStart(),
          sourceOperandIndex, sourceRole, sourceType, sourceSize, sourceText,
          sourceBlock, sourceInstructionIndex, sourceOpcode, sourceInstructionText,
          sinkOperandIndex, sinkRole, sinkType, sinkSize, sinkText, sinkBlock,
          sinkInstructionIndex, sinkOpcode,
          sinkInstructionText, storageKind, storageKey, provenance, edgeIndex
        order by edgeIndex
    """
    try:
        detail = _microcode_operand_detail(role, function_name_or_address)
        if detail.level != "full":
            return json.dumps(
                {
                    "status": _MICROCODE_DETAIL_STATUS[detail.level],
                    "role": role,
                    "function_name": detail.function_name,
                    "function_address": detail.function_address,
                    "reason": detail.reason,
                    "edges": [],
                }
            )
        function_name = detail.function_name
        function_address = detail.function_address
        rows = _run_json_query(flow_query)
        edges = [
            {
                "edge_index": row[23],
                "storage_kind": row[20],
                "storage_key": row[21],
                "provenance": row[22],
                "source": {
                    "instruction_address": source_instruction_address,
                    "block": row[7],
                    "instruction_index": row[8],
                    "opcode": row[9],
                    "instruction": row[10],
                    "operand_index": row[2],
                    "operand_role": row[3],
                    "operand_type": row[4],
                    "operand_size": row[5],
                    "operand": row[6],
                },
                "sink": {
                    "instruction_address": sink_instruction_address,
                    "block": row[16],
                    "instruction_index": row[17],
                    "opcode": row[18],
                    "instruction": row[19],
                    "operand_index": row[11],
                    "operand_role": row[12],
                    "operand_type": row[13],
                    "operand_size": row[14],
                    "operand": row[15],
                },
            }
            for row in rows
        ]
        if not edges:
            return json.dumps(
                {
                    "status": "not_found",
                    "role": role,
                    "function_name": function_name,
                    "function_address": function_address,
                    "source_instruction_address": source_instruction_address,
                    "sink_instruction_address": sink_instruction_address,
                    "reason": (
                        "No direct same-block microcode def-use edge connects the "
                        "selected instruction addresses; this does not rule out longer "
                        "or cross-block flow."
                    ),
                    "edges": [],
                }
            )
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "function_name": function_name,
                "function_address": function_address,
                "source_instruction_address": source_instruction_address,
                "sink_instruction_address": sink_instruction_address,
                "scope": "same_block_direct_def_use",
                "edge_count": len(edges),
                "edges": edges,
            }
        )
    except Exception as error:
        logger.error("check_local_microcode_def_use failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


ARGUMENT_PROVENANCE_DEPTH = 3
"""How far back an inferred argument's producers are followed."""


SYSV_ARGUMENT_REGISTERS: tuple[tuple[str, ...], ...] = (
    ("rdi", "edi", "di", "dil"),
    ("rsi", "esi", "si", "sil"),
    ("rdx", "edx", "dx", "dl"),
    ("rcx", "ecx", "cx", "cl"),
    ("r8", "r8d", "r8w", "r8b"),
    ("r9", "r9d", "r9w", "r9b"),
)
"""Integer argument registers in order, for the platform ABI these binaries use.

A call that the decompiler did not lower with a typed signature carries no argument
operands at all, which is the ordinary case for a call to a library or local
function. What it does carry is the architectural fact that the arguments were placed
in these registers before the branch, which is what a person reads off the
disassembly. Aliases are listed with each position because a narrower write to the
same register is the same argument.
"""


@mcp.tool()
def list_call_arguments(
    role: InputRole,
    function_name_or_address: str,
    callee_name_contains: str = "",
    include_arguments: bool = True,
    offset: int | None = None,
    limit: int | None = None,
) -> str:
    """List what each call in a function passes, and which local value defines it.

    Pass ``include_arguments=False`` for the index alone -- one line per call, no
    argument detail. That is the cheap form to read first on a function with many
    calls; then call again with ``callee_name_contains`` set to the one that matters.

    This is the one step across a call boundary that the local relations cannot
    take. ``list_local_def_use_edges`` stops at the edge of a function and says so —
    it does not relate an argument to a callee parameter — so a claim of the form
    "this value reaches an operation inside the callee" had no evidence available to
    it at all, however many rounds were spent on bodies and call graphs.

    Each call site is reported with its callee, every argument by position, and the
    local definitions that reach that argument. Follow it by reading the callee with
    ``get_pseudocode`` or ``summarize_local_def_use_edges``: the argument position
    here is the parameter position there, which is what connects a value produced in
    one function to an operation performed in another.

    Read ``argument_detail`` first, because the two kinds of answer differ in
    strength. "lowered" means the decompiler gave the call a typed signature -- in
    practice a compiler intrinsic or a known prototype -- and the positions and
    reaching definitions are its own. "abi_inferred" means the call was emitted as a
    bare target, which is the ordinary case: one measured function held twenty-four
    calls, of which three were to memcpy and two computed a length, and every one of
    those five was bare while the only typed pair were stack-canary reads. For those,
    each position reports the last write to that argument register before the branch.

    Each inferred position carries a short provenance chain rather than one step:
    the move into the argument register names a microcode temporary and says nothing
    about what was computed, so the producers of that temporary are followed back
    through the same-block relation. The chain ends where that block does.

    The ABI fixes six integer positions; the callee's real arity does not. A position
    beyond what the callee takes reports whatever last wrote that register, which may
    belong to unrelated earlier code, so read the provenance rather than the position
    count. An abi_inferred position is a reading of the disassembly, not a proof. It is
    ordered by address rather than by control flow, so a write on a path not taken
    can be reported; a register left untouched shows whatever last wrote it, which
    may belong to an earlier call; and the callee's real arity is unknown, so a
    trailing position may name a register the callee never reads. Confirm one before
    resting a claim on it -- ``get_microcode_slice`` around the two addresses shows
    what actually runs between them.

    Where arguments are "lowered", their reaching definitions come from the
    same-block direct def-use relation, so an argument defined in an earlier block
    has no definition listed and an empty ``defined_by`` is not evidence that the
    argument is unconstrained. An indirect call names no callee, and nothing here
    resolves memory aliases or proves the callee uses the parameter.
    """
    page = _resolve_pagination(offset, limit)
    if page is None:
        return _INVALID_PAGINATION
    offset, limit = page
    callee_filter = (
        f'and callText.matches("%" + {json.dumps(callee_name_contains)} + "%")'
        if callee_name_contains
        else ""
    )
    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::MicrocodeInstruction call, Binary::MicrocodeOperand arg,
          string callAddress, string callText, int argIndex, string argOperand,
          string argType
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_filter(function_name_or_address)} and
          call.getBlock().getFunction() = f and
          arg.getInstruction() = call and arg.getRole() = "argument" and
          callAddress = call.getAddress() and callText = call.getText() and
          argIndex = arg.getIndex() and argOperand = arg.getOperand() and
          argType = arg.getType()
          {callee_filter}
        select callAddress, callText, argIndex, argOperand, argType
        order by callAddress, argIndex
    """
    site_query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::MicrocodeInstruction call, string callAddress, string callText
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_filter(function_name_or_address)} and
          call.getBlock().getFunction() = f and call.isCall() and
          callAddress = call.getAddress() and callText = call.getText()
          {callee_filter}
        select callAddress, callText
        order by callAddress
    """
    definition_query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::MicrocodeDefUseEdge edge, Binary::MicrocodeOperand arg,
          string callAddress, int argIndex, string defAddress, string defText,
          string storageKey
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_filter(function_name_or_address)} and
          edge.getFunction() = f and
          arg = edge.getUse() and arg.getRole() = "argument" and
          callAddress = arg.getInstruction().getAddress() and
          argIndex = arg.getIndex() and
          defAddress = edge.getDefinition().getInstruction().getAddress() and
          defText = edge.getDefinition().getInstruction().getText() and
          storageKey = edge.getStorageKey()
        select callAddress, argIndex, defAddress, defText, storageKey
        order by callAddress, argIndex
    """
    try:
        detail = _microcode_operand_detail(role, function_name_or_address)
        if detail.level != "full":
            return json.dumps({
                "status": _MICROCODE_DETAIL_STATUS[detail.level],
                "role": role,
                "function_name": detail.function_name,
                "function_address": detail.function_address,
                "reason": detail.reason,
                "call_sites": [],
            })
        definitions: dict[tuple[str, int], list[dict[str, str]]] = {}
        for row in _run_json_query(definition_query):
            definitions.setdefault((row[0], row[1]), []).append({
                "instruction_address": row[2],
                "instruction": row[3],
                "storage_key": row[4],
            })

        # Every call is listed, not only the ones carrying a lowered argument list.
        # Reporting just the latter made a function with three memcpy calls answer
        # "two call sites", both of them stack-canary intrinsics, which reads as
        # "there is no memcpy here" rather than "its arguments are not represented".
        # Where no typed argument list exists, fall back to the ABI: report the last
        # write to each argument register before the branch. This is what a person
        # reads off the disassembly, and without it the calls that matter -- the
        # ordinary ones -- carry no argument evidence at all.
        alias_position = {
            alias: position
            for position, aliases in enumerate(SYSV_ARGUMENT_REGISTERS)
            for alias in aliases
        }
        register_query = f"""
            import Binary
            from Binary::BinaryInput input, Binary::Function f,
              Binary::MicrocodeOperand op, string regName, string defAddress,
              string defText
            where input.getFile() = f.getFile() and
              input.getRole() = {json.dumps(role)} and
              {_function_filter(function_name_or_address)} and
              op.getInstruction().getBlock().getFunction() = f and
              op.getRole() = "dest" and
              microcode_operand_registers(op, _, regName) and
              defAddress = op.getInstruction().getAddress() and
              defText = op.getInstruction().getText()
            select defAddress, regName, defText
            order by defAddress
        """
        writes: list[tuple[str, int, str]] = []
        for row in (_run_json_query(register_query) if include_arguments else []):
            position = alias_position.get(row[1])
            if position is not None:
                writes.append((row[0], position, row[2]))

        # One hop names the move into the argument register, whose source is a
        # microcode temporary -- "mov rt1.8, rdi.8" says nothing about what was
        # computed. The instruction that produced the temporary is the one carrying
        # the arithmetic a bounds claim turns on, so the chain is followed back
        # through the same-block relation until it leaves that block.
        producers: dict[str, list[tuple[str, str]]] = {}
        if include_arguments:
            producer_query = f"""
                import Binary
                from Binary::BinaryInput input, Binary::Function f,
                  Binary::MicrocodeDefUseEdge edge, string useAddress,
                  string defAddress, string defText
                where input.getFile() = f.getFile() and
                  input.getRole() = {json.dumps(role)} and
                  {_function_filter(function_name_or_address)} and
                  edge.getFunction() = f and
                  useAddress = edge.getUse().getInstruction().getAddress() and
                  defAddress = edge.getDefinition().getInstruction().getAddress() and
                  defText = edge.getDefinition().getInstruction().getText()
                select useAddress, defAddress, defText
            """
            for row in _run_json_query(producer_query):
                if row[0] != row[1]:
                    producers.setdefault(row[0], []).append((row[1], row[2]))

        # The same-block relation ends at the block, and the arithmetic a bounds
        # claim turns on is routinely computed in an earlier one, so a chain that
        # stops there names a temporary and nothing else. Where it stops, continue on
        # the last write to a register this instruction reads, ordered by address --
        # the same reading of the disassembly the argument positions themselves are,
        # and carrying the same caveat that it does not follow control flow.
        reads: dict[str, list[str]] = {}
        writes_by_register: dict[str, list[tuple[str, str]]] = {}
        if include_arguments:
            operand_query = f"""
                import Binary
                from Binary::BinaryInput input, Binary::Function f,
                  Binary::MicrocodeOperand op, string regName, string addr,
                  string role, string text
                where input.getFile() = f.getFile() and
                  input.getRole() = {json.dumps(role)} and
                  {_function_filter(function_name_or_address)} and
                  op.getInstruction().getBlock().getFunction() = f and
                  microcode_operand_registers(op, _, regName) and
                  role = op.getRole() and
                  addr = op.getInstruction().getAddress() and
                  text = op.getInstruction().getText()
                select addr, role, regName, text
                order by addr
            """
            for row in _run_json_query(operand_query):
                if row[1] == "dest":
                    writes_by_register.setdefault(row[2], []).append((row[0], row[3]))
                else:
                    reads.setdefault(row[0], []).append(row[2])

        def preceding_write(address: str, text: str) -> tuple[str, str] | None:
            best: tuple[str, str] | None = None
            for register in reads.get(address, []):
                for write_address, write_text in writes_by_register.get(register, []):
                    if write_address < address and (
                        best is None or write_address > best[0]
                    ):
                        best = (write_address, write_text)
            return best

        def provenance(address: str, text: str) -> list[dict[str, str]]:
            chain = [{"instruction_address": address, "instruction": text}]
            seen = {address}
            for _ in range(ARGUMENT_PROVENANCE_DEPTH):
                current = chain[-1]["instruction_address"]
                nxt = producers.get(current, [])
                step = next((item for item in nxt if item[0] not in seen), None)
                if step is None:
                    fallback = preceding_write(current, chain[-1]["instruction"])
                    step = fallback if fallback and fallback[0] not in seen else None
                if step is None:
                    break
                seen.add(step[0])
                chain.append({"instruction_address": step[0], "instruction": step[1]})
            return chain

        def abi_arguments(call_address: str) -> list[dict[str, object]]:
            latest: dict[int, tuple[str, str]] = {}
            for def_address, position, def_text in writes:
                if def_address < call_address:
                    latest[position] = (def_address, def_text)
            return [
                {
                    "position": position,
                    "register": SYSV_ARGUMENT_REGISTERS[position][0],
                    "defined_by": provenance(*latest[position]),
                }
                for position in sorted(latest)
            ]

        sites: dict[str, dict[str, object]] = {}
        for row in _run_json_query(site_query):
            sites[row[0]] = {
                "call_address": row[0],
                "call": row[1],
                "argument_detail": (
                    "abi_inferred" if include_arguments else "not_requested"
                ),
                "arguments": abi_arguments(row[0]) if include_arguments else [],
            }
        for row in _run_json_query(query):
            site = sites.setdefault(row[0], {
                "call_address": row[0],
                "call": row[1],
                "argument_detail": "lowered",
                "arguments": [],
            })
            if site["argument_detail"] != "lowered":
                # A lowered list is the decompiler's own answer; inferred positions
                # are a reading of the ABI. Mixing them labelled one site "lowered"
                # while carrying six inferred registers beside its single real
                # argument.
                site["argument_detail"] = "lowered"
                site["arguments"] = []
            arguments = site["arguments"]
            assert isinstance(arguments, list)
            arguments.append({
                "position": row[2],
                "operand": row[3],
                "operand_type": row[4],
                "defined_by": definitions.get((row[0], row[2]), []),
            })
        ordered = sorted(sites.values(), key=lambda site: str(site["call_address"]))
        page_sites = ordered[offset : offset + limit]
        return json.dumps({
            "status": "success",
            "role": role,
            "function_name": detail.function_name,
            "function_address": detail.function_address,
            "scope": "call_arguments_with_same_block_reaching_definitions",
            "offset": offset,
            "total": len(ordered),
            "has_more": offset + len(page_sites) < len(ordered),
            "call_sites": page_sites,
        })
    except Exception as error:
        logger.error("list_call_arguments failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


def _def_use_edge_query(
    role: InputRole,
    function_name_or_address: str,
    storage_key: str,
) -> str:
    """Build the local def-use edge relation query shared by both readers.

    The summary and the listing must describe the same relation, or a storage key
    the summary reports would page to nothing in the listing.
    """
    storage_filter = (
        f"and storageKey = {json.dumps(storage_key)}" if storage_key else ""
    )
    return f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f,
          Binary::MicrocodeDefUseEdge edge,
          Binary::MicrocodeOperand source, Binary::MicrocodeOperand sink,
          int edgeIndex, string storageKind, string storageKey, string provenance
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_filter(function_name_or_address)} and
          edge.getFunction() = f and
          edgeIndex = edge.getIndex() and
          source = edge.getDefinition() and sink = edge.getUse() and
          storageKind = edge.getStorageKind() and
          storageKey = edge.getStorageKey() and
          provenance = edge.getProvenance()
          {storage_filter}
        select edgeIndex, storageKind, storageKey, provenance,
          source.getInstruction().getAddress(),
          source.getInstruction().getBlock().getSerial(),
          source.getInstruction().getOpcode(),
          source.getInstruction().getText(), source.getOperand(),
          source.getRole(),
          sink.getInstruction().getAddress(),
          sink.getInstruction().getBlock().getSerial(),
          sink.getInstruction().getOpcode(),
          sink.getInstruction().getText(), sink.getOperand(),
          sink.getRole()
        order by edgeIndex
    """


@mcp.tool()
def summarize_local_def_use_edges(
    role: InputRole,
    function_name_or_address: str,
) -> str:
    """Report which storage locations a function's def-use relation covers.

    ``list_local_def_use_edges`` returns edges in index order, so on any real
    function a page is an arbitrary slice of the relation: one measured function
    held 3463 edges, of which a 200-edge page is 5.8% selected by nothing. That page
    is both too large to carry and too narrow to answer "does this value reach a
    memory operation", because the edge that matters is unlikely to sit in it.

    This is the map for that territory. One row per storage location — a register or
    a stack slot — with how many edges carry it and the instruction-address span it
    covers, so the whole relation is represented in a bounded result. Pick a row and
    call ``list_local_def_use_edges`` with its ``storage_key`` to read only the edges
    that carry it, then ``check_local_microcode_def_use`` to confirm one pair.

    The scope limits of the underlying relation are unchanged: these are same-block
    direct edges, not ordered paths, not joined across blocks, and no memory aliases
    are resolved. A storage location absent here is not evidence that no flow exists.
    """
    try:
        detail = _microcode_operand_detail(role, function_name_or_address)
        if detail.level != "full":
            return json.dumps({
                "status": _MICROCODE_DETAIL_STATUS[detail.level],
                "role": role,
                "function_name": detail.function_name,
                "function_address": detail.function_address,
                "reason": detail.reason,
                "storage_locations": [],
            })
        rows = _run_json_query(_def_use_edge_query(role, function_name_or_address, ""))
        grouped: dict[tuple[str, str], dict[str, object]] = {}
        for row in rows:
            key = (row[1], row[2])
            addresses = (row[4], row[10])
            entry = grouped.get(key)
            if entry is None:
                grouped[key] = {
                    "storage_kind": row[1],
                    "storage_key": row[2],
                    "edges": 1,
                    "first_instruction_address": min(addresses),
                    "last_instruction_address": max(addresses),
                }
                continue
            entry["edges"] = int(entry["edges"]) + 1
            entry["first_instruction_address"] = min(
                str(entry["first_instruction_address"]), *addresses
            )
            entry["last_instruction_address"] = max(
                str(entry["last_instruction_address"]), *addresses
            )
        locations = sorted(
            grouped.values(),
            key=lambda entry: (-int(entry["edges"]), str(entry["storage_key"])),
        )
        return json.dumps({
            "status": "success",
            "role": role,
            "function_name": detail.function_name,
            "function_address": detail.function_address,
            "scope": "same_block_direct_def_use",
            "total_edges": len(rows),
            "storage_locations": locations,
        })
    except Exception as error:
        logger.error("summarize_local_def_use_edges failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def list_local_def_use_edges(
    role: InputRole,
    function_name_or_address: str,
    storage_key: str = "",
    offset: int | None = None,
    limit: int | None = None,
) -> str:
    """List the direct same-block microcode def-use edges inside one function.

    Every returned edge is an endpoint pair check_local_microcode_def_use will
    confirm, so this is how to find a pair that exists instead of guessing one.
    Pass storage_key to keep only edges carrying one storage location, which is how
    to follow a single register or stack slot.

    The listing is the extracted local def-use relation and nothing more. It does not
    order edges into a path, join edges across blocks, resolve memory aliases, or
    relate an argument to a callee parameter. An absent edge is not evidence that no
    flow exists.
    """
    page = _resolve_pagination(offset, limit)
    if page is None:
        return _INVALID_PAGINATION
    offset, limit = page
    edge_query = _def_use_edge_query(role, function_name_or_address, storage_key)
    try:
        detail = _microcode_operand_detail(role, function_name_or_address)
        if detail.level != "full":
            return json.dumps(
                {
                    "status": _MICROCODE_DETAIL_STATUS[detail.level],
                    "role": role,
                    "function_name": detail.function_name,
                    "function_address": detail.function_address,
                    "reason": detail.reason,
                    "edges": [],
                }
            )
        rows = _run_json_query(edge_query)
        page_rows = rows[offset : offset + limit]
        edges = [
            {
                "edge_index": row[0],
                "storage_kind": row[1],
                "storage_key": row[2],
                "provenance": row[3],
                "source": {
                    "instruction_address": row[4],
                    "block": row[5],
                    "opcode": row[6],
                    "instruction": row[7],
                    "operand": row[8],
                    "operand_role": row[9],
                },
                "sink": {
                    "instruction_address": row[10],
                    "block": row[11],
                    "opcode": row[12],
                    "instruction": row[13],
                    "operand": row[14],
                    "operand_role": row[15],
                },
            }
            for row in page_rows
        ]
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "function_name": detail.function_name,
                "function_address": detail.function_address,
                "storage_key": storage_key,
                "scope": "same_block_direct_def_use",
                "offset": offset,
                "total": len(rows),
                "has_more": offset + len(page_rows) < len(rows),
                "edges": edges,
            }
        )
    except Exception as error:
        logger.error("list_local_def_use_edges failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


def _build_call_neighbors_query(
    role: InputRole,
    function_name_or_address: str,
    direction: Literal["callers", "callees"],
) -> str:
    root_constraint = "callee = root" if direction == "callers" else "caller = root"
    return f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function root,
          Binary::Function caller, Binary::Function callee, string provenance,
          string siteAddress, string callerAddress, string calleeAddress, int strength
        where input.getFile() = root.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_selector("root", function_name_or_address)} and
          caller.getFile() = root.getFile() and callee.getFile() = root.getFile() and
          callerAddress = caller.getAddressStart() and
          calleeAddress = callee.getAddressStart() and
          {root_constraint} and (
            exists(Binary::Call call |
              call.getCaller() = caller and call.getCallee() = callee and
              call.isDirect() and provenance = "assembly_direct_xref" and
              siteAddress = call.getInstruction().getAddress() and strength = 4
            )
            or
            exists(Binary::Call call |
              call.getCaller() = caller and call.getCallee() = callee and
              call.isIndirect() and provenance = "assembly_indirect_xref" and
              siteAddress = call.getInstruction().getAddress() and strength = 3
            )
            or
            exists(Binary::CallExpression call |
              call.getFunction() = caller and call.getCallee() = callee and
              provenance = "hexrays_pseudocode" and
              siteAddress = call.getAddress() and strength = 2
            )
            or
            exists(Binary::MicrocodeKeyInstruction instruction |
              instruction.getFunction() = caller and instruction.getCallee() = callee and
              provenance = "hexrays_microcode" and
              siteAddress = instruction.getAddress() and strength = 3
            )
          )
        select root.getName(), root.getAddressStart(), caller.getName(),
          callerAddress, callee.getName(), calleeAddress,
          provenance, siteAddress, strength
        order by callerAddress, calleeAddress, strength desc,
          provenance, siteAddress
    """


def _get_call_neighbors(
    role: InputRole,
    function_name_or_address: str,
    direction: Literal["callers", "callees"],
) -> str:
    try:
        rows = _run_json_query(
            _build_call_neighbors_query(role, function_name_or_address, direction)
        )
        root_rows = rows or _run_json_query(
            f"""
                import Binary
                from Binary::BinaryInput input, Binary::Function f
                where input.getFile() = f.getFile() and
                  input.getRole() = {json.dumps(role)} and
                  {_function_filter(function_name_or_address)}
                select f.getName(), f.getAddressStart()
            """
        )
        grouped: dict[tuple[str, str, str, str], list[list]] = {}
        for row in rows:
            key = (str(row[2]), str(row[3]), str(row[4]), str(row[5]))
            grouped.setdefault(key, []).append(row)

        edges = []
        for (caller, caller_address, callee, callee_address), matches in grouped.items():
            sources = [
                {
                    "provenance": str(row[6]),
                    "site_address": str(row[7]),
                    "strength": int(row[8]),
                }
                for row in matches
            ]
            primary = sources[0]
            edges.append(
                {
                    "caller": caller,
                    "caller_address": caller_address,
                    "callee": callee,
                    "callee_address": callee_address,
                    "verified": primary["provenance"] == "assembly_direct_xref",
                    "provenance": primary["provenance"],
                    "confidence": (
                        "high" if primary["provenance"] == "assembly_direct_xref" else "medium"
                    ),
                    "sources": sources,
                }
            )

        return json.dumps(
            {
                "status": "success",
                "role": role,
                "direction": direction,
                "root": {
                    "name": str(root_rows[0][0]) if root_rows else "",
                    "address": str(root_rows[0][1]) if root_rows else "",
                    "selector": function_name_or_address,
                },
                "found": bool(root_rows),
                "edge_count": len(edges),
                "edges": edges,
            }
        )
    except Exception as error:
        logger.error("get_%s failed: %s", direction, error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def get_callers(role: InputRole, function_name_or_address: str) -> str:
    """Return every resolved one-hop caller with source-specific provenance."""
    return _get_call_neighbors(role, function_name_or_address, "callers")


@mcp.tool()
def get_callees(role: InputRole, function_name_or_address: str) -> str:
    """Return every resolved one-hop callee with source-specific provenance."""
    return _get_call_neighbors(role, function_name_or_address, "callees")


CALL_PATH_MAX_DEPTH = 12
"""Ceiling on how far :func:`find_call_path` will search."""


def _resolved_call_edges(role: InputRole) -> list[list]:
    """Return every resolved call edge on one side, as caller/callee addresses.

    One query rather than one per hop: a breadth-first search issues a query per
    frontier, and a frontier a few hops out of a common helper is thousands of
    functions wide. The whole relation is a join over the same three sources a
    one-hop neighbour query already reads, and the query cache retains it, so the
    cost is paid once per side per process.
    """
    return _run_json_query(f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function caller,
          Binary::Function callee, string provenance, string callerAddress,
          string calleeAddress, string callerName, string calleeName
        where input.getFile() = caller.getFile() and
          input.getRole() = {json.dumps(role)} and
          caller.getFile() = callee.getFile() and
          callerAddress = caller.getAddressStart() and
          calleeAddress = callee.getAddressStart() and
          callerName = caller.getName() and calleeName = callee.getName() and (
            exists(Binary::Call call |
              call.getCaller() = caller and call.getCallee() = callee and
              call.isDirect() and provenance = "assembly_direct_xref"
            )
            or
            exists(Binary::Call call |
              call.getCaller() = caller and call.getCallee() = callee and
              call.isIndirect() and provenance = "assembly_indirect_xref"
            )
            or
            exists(Binary::CallExpression call |
              call.getFunction() = caller and call.getCallee() = callee and
              provenance = "hexrays_pseudocode"
            )
            or
            exists(Binary::MicrocodeKeyInstruction instruction |
              instruction.getFunction() = caller and
              instruction.getCallee() = callee and
              provenance = "hexrays_microcode"
            )
          )
        select callerAddress, callerName, calleeAddress, calleeName, provenance
        order by callerAddress, calleeAddress, provenance
    """)


def _resolve_one_function(role: InputRole, selector: str) -> tuple[str, str] | None:
    rows = _run_json_query(f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function f
        where input.getFile() = f.getFile() and
          input.getRole() = {json.dumps(role)} and
          {_function_filter(selector)}
        select f.getAddressStart(), f.getName()
    """)
    if len(rows) != 1:
        return None
    return str(rows[0][0]), str(rows[0][1])


@mcp.tool()
def find_call_path(
    role: InputRole,
    from_function: str,
    to_function: str,
    max_depth: int = 6,
) -> str:
    """Return a shortest resolved call path between two functions on one side.

    Answers whether an operation can occur during the execution of another, which
    ``get_callees`` answers only one hop at a time and ``verify_call_chain``
    answers only for a chain already guessed correctly. A claim that some
    intervening operation is or is not reachable from a changed function is a
    reachability question, and this is the only tool that decides one.

    A negative result is bounded, never a proof of unreachability: it covers
    resolved edges only, so a call through a function pointer or a jump table is
    invisible to it, and it stops at ``max_depth``. The result says so explicitly
    so the absence of a path cannot be read as evidence of absence.
    """
    depth_limit = max(1, min(int(max_depth), CALL_PATH_MAX_DEPTH))
    try:
        source = _resolve_one_function(role, from_function)
        target = _resolve_one_function(role, to_function)
        unresolved = [
            selector
            for selector, resolved in (
                (from_function, source),
                (to_function, target),
            )
            if resolved is None
        ]
        if unresolved or source is None or target is None:
            return json.dumps({
                "status": "failure",
                "error": (
                    "selector "
                    + ", ".join(repr(selector) for selector in unresolved)
                    + f" names no single function in the {role} binary"
                ),
                "remediation": [
                    (
                        "Check the role: a function present on one side may be "
                        "absent or renamed on the other."
                    ),
                    (
                        "Use an identity from the candidate scope or from a caller "
                        "or callee listing."
                    ),
                ],
            })

        successors: dict[str, list[tuple[str, str]]] = {}
        names: dict[str, str] = {}
        for caller_address, caller_name, callee_address, callee_name, provenance in (
            _resolved_call_edges(role)
        ):
            successors.setdefault(str(caller_address), []).append(
                (str(callee_address), str(provenance))
            )
            names.setdefault(str(caller_address), str(caller_name))
            names.setdefault(str(callee_address), str(callee_name))

        source_address, source_name = source
        target_address, target_name = target
        names[source_address] = source_name
        names[target_address] = target_name
        # Breadth-first, so the first arrival at the target is a shortest path and
        # the reported hop count is the real distance rather than one walk's length.
        previous: dict[str, tuple[str, str]] = {}
        frontier = [source_address]
        seen = {source_address}
        depth = 0
        while frontier and target_address not in seen and depth < depth_limit:
            depth += 1
            following: list[str] = []
            for address in frontier:
                for callee_address, provenance in successors.get(address, []):
                    if callee_address in seen:
                        continue
                    seen.add(callee_address)
                    previous[callee_address] = (address, provenance)
                    following.append(callee_address)
            frontier = following

        if target_address not in seen:
            return json.dumps({
                "status": "success",
                "role": role,
                "from": {"name": source_name, "address": source_address},
                "to": {"name": target_name, "address": target_address},
                "max_depth": depth_limit,
                "reachable": False,
                "path": [],
                "bound": (
                    "No path of resolved call edges within max_depth. Unresolved "
                    "indirect calls are not edges here, so this does not establish "
                    "that the target cannot execute."
                ),
            })

        path: list[dict[str, str]] = []
        cursor = target_address
        while cursor != source_address:
            caller_address, provenance = previous[cursor]
            path.append({
                "caller": names.get(caller_address, ""),
                "caller_address": caller_address,
                "callee": names.get(cursor, ""),
                "callee_address": cursor,
                "provenance": provenance,
            })
            cursor = caller_address
        path.reverse()
        return json.dumps({
            "status": "success",
            "role": role,
            "from": {"name": source_name, "address": source_address},
            "to": {"name": target_name, "address": target_address},
            "max_depth": depth_limit,
            "reachable": True,
            "depth": len(path),
            "path": path,
            "bound": (
                "A shortest path of resolved call edges. Reachability in the call "
                "graph is not proof that this path executes for a given input."
            ),
        })
    except Exception as error:
        logger.error("find_call_path failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


@mcp.tool()
def verify_call_chain(role: InputRole, function_names: list[str]) -> str:
    """Resolve an ordered name/address chain and report source provenance."""
    if len(function_names) < 2:
        return json.dumps(
            {
                "status": "failure",
                "error": "function_names must contain at least two names",
            }
        )
    branches = []
    for index, (caller, callee) in enumerate(itertools.pairwise(function_names)):
        branches.append(
            f"(edgeIndex = {index} and {_function_selector('caller', caller)} and "
            f"{_function_selector('callee', callee)})"
        )
    query = f"""
        import Binary
        from Binary::BinaryInput input, Binary::Function caller,
          Binary::Function callee, int edgeIndex, string provenance,
          string siteAddress, int strength
        where input.getFile() = caller.getFile() and
          input.getRole() = {json.dumps(role)} and
          caller.getFile() = callee.getFile() and
          ({" or ".join(branches)}) and (
            exists(Binary::Call call |
              call.getCaller() = caller and call.getCallee() = callee and
              call.isDirect() and provenance = "assembly_direct_xref" and
              siteAddress = call.getInstruction().getAddress() and strength = 4
            )
            or
            exists(Binary::Call call |
              call.getCaller() = caller and call.getCallee() = callee and
              call.isIndirect() and provenance = "assembly_indirect_xref" and
              siteAddress = call.getInstruction().getAddress() and strength = 3
            )
            or
            exists(Binary::CallExpression call |
              call.getFunction() = caller and call.getCallee() = callee and
              provenance = "hexrays_pseudocode" and
              siteAddress = call.getAddress() and strength = 2
            )
            or
            exists(Binary::MicrocodeKeyInstruction instruction |
              instruction.getFunction() = caller and instruction.getCallee() = callee and
              provenance = "hexrays_microcode" and
              siteAddress = instruction.getAddress() and strength = 3
            )
          )
        select edgeIndex, caller.getName(), caller.getAddressStart(),
          callee.getName(), callee.getAddressStart(), provenance, siteAddress, strength
        order by edgeIndex, strength desc, provenance, siteAddress
    """
    try:
        rows = _run_json_query(query)
        rows_by_index: dict[int, list[list]] = {}
        for row in rows:
            rows_by_index.setdefault(int(row[0]), []).append(row)
        ambiguous = [
            index
            for index, matches in rows_by_index.items()
            if len({(row[2], row[4]) for row in matches}) > 1
        ]
        if ambiguous:
            return json.dumps(
                {
                    "status": "failure",
                    "error": "function names resolved to ambiguous direct edges",
                    "ambiguous_edge_indexes": ambiguous,
                }
            )
        edges = []
        for index, (requested_caller, requested_callee) in enumerate(
            itertools.pairwise(function_names)
        ):
            matches = rows_by_index.get(index, [])
            match_row = matches[0] if matches else None
            sources = [
                {
                    "provenance": row[5],
                    "site_address": row[6],
                    "strength": int(row[7]),
                }
                for row in matches
            ]
            provenance = str(match_row[5]) if match_row else "unresolved"
            caller = str(match_row[1]) if match_row else requested_caller
            callee = str(match_row[3]) if match_row else requested_callee
            edges.append(
                {
                    "index": index,
                    "caller": caller,
                    "callee": callee,
                    "requested_caller": requested_caller,
                    "requested_callee": requested_callee,
                    "resolved": match_row is not None,
                    "verified": provenance == "assembly_direct_xref",
                    "provenance": provenance,
                    "confidence": (
                        "high"
                        if provenance == "assembly_direct_xref"
                        else "medium"
                        if match_row
                        else "none"
                    ),
                    "caller_address": match_row[2] if match_row else "",
                    "callee_address": match_row[4] if match_row else "",
                    "sources": sources,
                }
            )
        return json.dumps(
            {
                "status": "success",
                "role": role,
                "complete": all(edge["resolved"] for edge in edges),
                "direct_complete": all(edge["verified"] for edge in edges),
                "edges": edges,
            }
        )
    except Exception as error:
        logger.error("verify_call_chain failed: %s", error)
        return json.dumps({"status": "failure", "error": str(error)})


def _execute_query_json(database_path: str, query_path: str) -> dict:
    """Execute a query once and decode its select tuples as JSON."""
    database_path = _validate_database_path(database_path)
    bqrs_path = tempfile.mkstemp(suffix=".bqrs")[1]
    try:
        runtime = _codeql_runtime()
        runtime.execute_query(database_path, query_path, bqrs_path)
        payload = json.loads(runtime.decode_json(bqrs_path))
        select_result = payload.get("#select", {})
        return {
            "status": "success",
            "tuples": select_result.get("tuples", []),
        }
    except CodeQLServerError as error:
        return {
            "status": "failure",
            "error": f"Query execution failed:\n{error}",
        }
    finally:
        if os.path.exists(bqrs_path):
            os.unlink(bqrs_path)


@mcp.custom_route("/health", methods=["GET"])
async def health_check(request: Request) -> PlainTextResponse:
    if error := _readiness_error():
        return PlainTextResponse(error, status_code=503)
    return PlainTextResponse("OK")


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    port = int(os.getenv("PORT", "8892"))
    database_path = _configured_database_path()
    runtime = _codeql_runtime()
    runtime.start(database_path)
    logger.info("Persistent CodeQL runtime ready for %s", database_path)
    try:
        logger.info("Starting BinQL MCP Server on port %d", port)
        host = os.getenv("HOST", "127.0.0.1")
        mcp.run(transport="http", host=host, port=port)
    finally:
        runtime.close()


if __name__ == "__main__":
    main()
