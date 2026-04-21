"""IDA Python script to generate BinExport2 protobuf files.

Run via: idat -A -S"export_binexport.py /output/path.BinExport" binary

This script runs inside IDA's Python environment (after auto-analysis)
and populates a BinExport2 protobuf with all functions, instructions,
basic blocks, flow graphs, and call graph data from the IDA database.

It does NOT require the BinExport IDA plugin - it generates the protobuf
directly using IDA's Python API.
"""

import hashlib
import os
import struct
import sys
import time
from pathlib import Path

# IDA auto-imports idc in script environment
try:
    import idc
except ImportError:
    pass

# Parse output path from ARGV
output_path = None
if hasattr(sys.modules.get("__main__", None), "ARGV"):
    argv = sys.modules["__main__"].ARGV
    if len(argv) > 1:
        output_path = argv[1]
if not output_path:
    try:
        if len(idc.ARGV) > 1:
            output_path = idc.ARGV[1]
    except (NameError, AttributeError):
        pass
if not output_path:
    output_path = os.environ.get("BINEXPORT_OUTPUT")

if not output_path:
    print("[BinExport] ERROR: No output path specified")
    print("[BinExport] Usage: idat -A -S\"export_binexport.py /path/output.BinExport\" binary")
    try:
        idc.qexit(1)
    except NameError:
        sys.exit(1)

print(f"[BinExport] Output: {output_path}")
print(f"[BinExport] Waiting for auto-analysis...")

import ida_auto
ida_auto.auto_wait()

print(f"[BinExport] Auto-analysis complete, generating BinExport2...")
start_time = time.time()

import ida_funcs
import ida_gdl
import ida_ida
import ida_idaapi
import ida_idp
import ida_nalt
import ida_segment
import ida_ua
import ida_bytes
import ida_name
import ida_xref
import idautils

# BinExport2 protobuf - generate manually since we can't import the
# package inside IDA's Python environment reliably
# Instead, use a minimal protobuf writer

class ProtobufWriter:
    """Minimal protobuf wire-format writer for BinExport2."""

    def __init__(self):
        self.data = bytearray()

    def _write_varint(self, value):
        while value > 0x7F:
            self.data.append((value & 0x7F) | 0x80)
            value >>= 7
        self.data.append(value & 0x7F)

    def _write_tag(self, field_number, wire_type):
        self._write_varint((field_number << 3) | wire_type)

    def write_string(self, field_number, value):
        if isinstance(value, str):
            value = value.encode("utf-8")
        self._write_tag(field_number, 2)  # length-delimited
        self._write_varint(len(value))
        self.data.extend(value)

    def write_uint64(self, field_number, value):
        self._write_tag(field_number, 0)  # varint
        self._write_varint(value)

    def write_int64(self, field_number, value):
        if value < 0:
            value = value + (1 << 64)
        self.write_uint64(field_number, value)

    def write_uint32(self, field_number, value):
        self.write_uint64(field_number, value)

    def write_int32(self, field_number, value):
        if value < 0:
            value = value + (1 << 32)
        self.write_uint64(field_number, value)

    def write_bool(self, field_number, value):
        self.write_uint64(field_number, 1 if value else 0)

    def write_double(self, field_number, value):
        self._write_tag(field_number, 1)  # 64-bit
        self.data.extend(struct.pack("<d", value))

    def write_bytes(self, field_number, value):
        self._write_tag(field_number, 2)
        self._write_varint(len(value))
        self.data.extend(value)

    def write_submessage(self, field_number, submessage):
        data = submessage.data
        self._write_tag(field_number, 2)
        self._write_varint(len(data))
        self.data.extend(data)

    def write_packed_uint32(self, field_number, values):
        if not values:
            return
        inner = ProtobufWriter()
        for v in values:
            inner._write_varint(v)
        self._write_tag(field_number, 2)
        self._write_varint(len(inner.data))
        self.data.extend(inner.data)

    def write_packed_int32(self, field_number, values):
        if not values:
            return
        inner = ProtobufWriter()
        for v in values:
            if v < 0:
                v = v + (1 << 32)
            inner._write_varint(v)
        self._write_tag(field_number, 2)
        self._write_varint(len(inner.data))
        self.data.extend(inner.data)


# ── BinExport2 field numbers ────────────────────────────────────────────
# Top-level BinExport2 message
META_INFO = 1
EXPRESSION = 2
OPERAND = 3
MNEMONIC = 4
INSTRUCTION = 5
BASIC_BLOCK = 6
FLOW_GRAPH = 7
CALL_GRAPH = 8
STRING_TABLE = 9
SECTION = 14

# MetaInformation
META_EXEC_NAME = 1
META_EXEC_ID = 2
META_ARCH_NAME = 3
META_TIMESTAMP = 4

# Expression
EXPR_TYPE = 1
EXPR_SYMBOL = 2
EXPR_IMMEDIATE = 3
EXPR_PARENT_INDEX = 4

# Operand
OPER_EXPR_INDEX = 1

# Mnemonic
MNEM_NAME = 1

# Instruction
INST_ADDRESS = 1
INST_CALL_TARGET = 2
INST_MNEM_INDEX = 3
INST_OPER_INDEX = 4
INST_RAW_BYTES = 5

# BasicBlock
BB_INDEX_RANGE = 1

# BasicBlock.IndexRange
IR_BEGIN = 1
IR_END = 2

# FlowGraph
FG_BB_INDEX = 1
FG_ENTRY_BB_INDEX = 3
FG_EDGE = 2

# FlowGraph.Edge
FGE_SRC = 1
FGE_TGT = 2
FGE_TYPE = 3

# CallGraph
CG_VERTEX = 1
CG_EDGE = 2

# CallGraph.Vertex
CGV_ADDRESS = 1
CGV_TYPE = 2
CGV_MANGLED_NAME = 3
CGV_DEMANGLED_NAME = 4

# CallGraph.Edge
CGE_SRC = 1
CGE_TGT = 2

# Section
SEC_ADDRESS = 1
SEC_SIZE = 2
SEC_FLAG_R = 3
SEC_FLAG_W = 4
SEC_FLAG_X = 5

# Expression types
EXPR_SYMBOL_TYPE = 1
EXPR_IMMEDIATE_INT = 2
EXPR_OPERATOR = 4
EXPR_REGISTER = 5
EXPR_SIZE_PREFIX = 6
EXPR_DEREFERENCE = 7

# FlowGraph Edge types
FGE_COND_TRUE = 1
FGE_COND_FALSE = 2
FGE_UNCONDITIONAL = 3
FGE_SWITCH = 4

# CallGraph Vertex types
CGV_NORMAL = 0
CGV_LIBRARY = 1
CGV_IMPORTED = 2
CGV_THUNK = 3


def get_arch_name():
    """Get the processor architecture name."""
    info = ida_idp.get_idp_name()
    bitness = 64 if ida_ida.inf_is_64bit() else 32
    mapping = {
        "ARM": f"aarch{bitness}",
        "pc": f"x86-{bitness}",
        "metapc": f"x86-{bitness}",
        "mips": f"mips-{bitness}",
        "ppc": f"ppc-{bitness}",
    }
    return mapping.get(info, f"{info}-{bitness}")


def get_input_file_hash():
    """Compute SHA256 of input file."""
    input_path = ida_nalt.get_input_file_path()
    if input_path and os.path.exists(input_path):
        h = hashlib.sha256()
        with open(input_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    return ""


def generate_binexport2():
    """Generate BinExport2 protobuf from current IDA database."""
    be = ProtobufWriter()

    # ── Meta information ─────────────────────────────────────────────
    meta = ProtobufWriter()
    input_name = ida_nalt.get_root_filename() or "unknown"
    meta.write_string(META_EXEC_NAME, input_name)
    meta.write_string(META_EXEC_ID, get_input_file_hash())
    meta.write_string(META_ARCH_NAME, get_arch_name())
    meta.write_int64(META_TIMESTAMP, int(time.time()))
    be.write_submessage(META_INFO, meta)

    # ── Collect mnemonics ────────────────────────────────────────────
    mnemonic_map = {}  # mnemonic_str -> index

    def get_mnemonic_index(mnem):
        if mnem not in mnemonic_map:
            mnemonic_map[mnem] = len(mnemonic_map)
        return mnemonic_map[mnem]

    # ── Collect expressions and operands ─────────────────────────────
    expressions = []  # list of ProtobufWriter
    expression_map = {}  # (type, symbol, imm) -> index
    operands = []  # list of ProtobufWriter

    def add_expression(expr_type, symbol="", immediate=0, parent_index=-1):
        key = (expr_type, symbol, immediate)
        if key in expression_map:
            return expression_map[key]
        idx = len(expressions)
        expr = ProtobufWriter()
        expr.write_uint32(EXPR_TYPE, expr_type)
        if symbol:
            expr.write_string(EXPR_SYMBOL, symbol)
        if immediate:
            expr.write_int64(EXPR_IMMEDIATE, immediate)
        if parent_index >= 0:
            expr.write_int32(EXPR_PARENT_INDEX, parent_index)
        expressions.append(expr)
        expression_map[key] = idx
        return idx

    def add_operand_for_insn(ea, insn):
        """Add operands for an instruction and return list of operand indices."""
        op_indices = []
        for i in range(8):
            op = insn.ops[i]
            if op.type == ida_ua.o_void:
                break
            oper = ProtobufWriter()
            expr_indices = []

            if op.type == ida_ua.o_reg:
                # dtype gives the operand size; convert to byte width for get_reg_name
                dtype_to_width = {0: 2, 1: 4, 2: 8, 3: 1, 7: 8, 14: 16, 15: 32}
                width = dtype_to_width.get(op.dtype, 8)
                try:
                    reg_name = ida_idp.get_reg_name(op.reg, width)
                except Exception:
                    reg_name = ""
                if not reg_name:
                    reg_name = f"reg{op.reg}"
                idx = add_expression(EXPR_REGISTER, symbol=reg_name)
                expr_indices.append(idx)
            elif op.type in (ida_ua.o_imm, ida_ua.o_near, ida_ua.o_far):
                idx = add_expression(EXPR_IMMEDIATE_INT, immediate=op.value)
                expr_indices.append(idx)
            elif op.type in (ida_ua.o_mem, ida_ua.o_displ, ida_ua.o_phrase):
                deref_idx = add_expression(EXPR_DEREFERENCE, symbol="[")
                expr_indices.append(deref_idx)
                if op.type == ida_ua.o_displ and op.reg != 0:
                    try:
                        reg_name = ida_idp.get_reg_name(op.reg, 8)
                    except Exception:
                        reg_name = f"reg{op.reg}"
                    if reg_name:
                        add_expression(EXPR_REGISTER, symbol=reg_name, parent_index=deref_idx)
                if op.addr or op.value:
                    add_expression(EXPR_IMMEDIATE_INT, immediate=op.addr or op.value, parent_index=deref_idx)
            else:
                idx = add_expression(EXPR_IMMEDIATE_INT, immediate=op.value)
                expr_indices.append(idx)

            oper.write_packed_uint32(OPER_EXPR_INDEX, expr_indices)
            op_idx = len(operands)
            operands.append(oper)
            op_indices.append(op_idx)

        return op_indices

    # ── Collect instructions ─────────────────────────────────────────
    instructions = []  # list of (address, ProtobufWriter)
    instruction_map = {}  # address -> instruction index

    # ── Collect basic blocks (unsorted initially) ────────────────────
    # Each entry: (bb_start_ea, bb_insn_indices, func_ea, bb_obj)
    raw_basic_blocks = []

    # ── Collect flow graphs (deferred - built after BB sorting) ──────
    # Each entry: (func_ea, entry_ea, [(bb_start_ea, [succ_start_eas, edge_types])])
    raw_flow_graphs = []

    # ── Collect call graph ───────────────────────────────────────────
    func_list = list(idautils.Functions())
    func_addr_to_vertex = {}
    cg_vertices = []
    cg_edges = []

    print(f"[BinExport] Processing {len(func_list)} functions...")

    for func_idx, func_ea in enumerate(func_list):
        func = ida_funcs.get_func(func_ea)
        if not func:
            continue

        # Build call graph vertex
        func_name = ida_name.get_name(func_ea) or f"sub_{func_ea:X}"
        demangled = ida_name.get_demangled_name(func_ea, 0, 0) or ""

        vtx = ProtobufWriter()
        vtx.write_uint64(CGV_ADDRESS, func_ea)

        flags = func.flags
        if flags & ida_funcs.FUNC_LIB:
            vtx.write_uint32(CGV_TYPE, CGV_LIBRARY)
        elif flags & ida_funcs.FUNC_THUNK:
            vtx.write_uint32(CGV_TYPE, CGV_THUNK)
        else:
            vtx.write_uint32(CGV_TYPE, CGV_NORMAL)

        vtx.write_string(CGV_MANGLED_NAME, func_name)
        if demangled and demangled != func_name:
            vtx.write_string(CGV_DEMANGLED_NAME, demangled)

        vertex_index = len(cg_vertices)
        func_addr_to_vertex[func_ea] = vertex_index
        cg_vertices.append(vtx)

        # Process basic blocks and instructions via flow chart
        try:
            fc = ida_gdl.FlowChart(func, flags=ida_gdl.FC_PREDS)
        except Exception:
            continue

        local_bbs = []  # (bb_start_ea, bb_insn_indices)
        fg_edges = []   # (src_start_ea, tgt_start_ea, edge_type)

        for bb in fc:
            bb_insn_indices = []
            ea = bb.start_ea

            while ea < bb.end_ea and ea != ida_idaapi.BADADDR:
                insn = ida_ua.insn_t()
                insn_len = ida_ua.decode_insn(insn, ea)
                if insn_len <= 0:
                    ea += 1
                    continue

                # Build instruction
                inst_idx = len(instructions)
                instruction_map[ea] = inst_idx

                inst = ProtobufWriter()
                # Use delta encoding for addresses
                if instructions:
                    delta = ea - instructions[-1][0]
                    if delta != 0:
                        inst.write_uint64(INST_ADDRESS, ea)
                else:
                    inst.write_uint64(INST_ADDRESS, ea)

                mnem = insn.get_canon_mnem()
                inst.write_uint32(INST_MNEM_INDEX, get_mnemonic_index(mnem))

                # Operands
                op_indices = add_operand_for_insn(ea, insn)
                inst.write_packed_uint32(INST_OPER_INDEX, op_indices)

                # Raw bytes
                raw = ida_bytes.get_bytes(ea, insn_len)
                if raw:
                    inst.write_bytes(INST_RAW_BYTES, raw)

                # Call targets
                for xref in idautils.XrefsFrom(ea, 0):
                    if xref.type in (ida_xref.fl_CF, ida_xref.fl_CN, ida_xref.fl_JF, ida_xref.fl_JN):
                        if ida_funcs.get_func(xref.to) and xref.to != func_ea:
                            inst.write_uint64(INST_CALL_TARGET, xref.to)

                bb_insn_indices.append(inst_idx)
                instructions.append((ea, inst))

                ea += insn_len

            if not bb_insn_indices:
                continue

            local_bbs.append((bb.start_ea, bb_insn_indices))
            raw_basic_blocks.append((bb.start_ea, bb_insn_indices))

            # Collect edges
            try:
                succ_list = list(bb.succs())
            except AttributeError:
                succ_list = [bb.succ(i) for i in range(bb.nsucc())]

            for succ_i, succ in enumerate(succ_list):
                if len(succ_list) == 1:
                    etype = FGE_UNCONDITIONAL
                elif succ_i == 0:
                    etype = FGE_COND_TRUE
                else:
                    etype = FGE_COND_FALSE
                fg_edges.append((bb.start_ea, succ.start_ea, etype))

        if not local_bbs:
            continue

        # Store raw flow graph data (will be built after BB sorting)
        local_bb_addrs = set(addr for addr, _ in local_bbs)
        raw_flow_graphs.append((func_ea, local_bb_addrs, fg_edges))

        if func_idx % 500 == 0 and func_idx > 0:
            print(f"[BinExport]   Processed {func_idx}/{len(func_list)} functions...")

    # ── Sort basic blocks by address and build final BB list ─────────
    print(f"[BinExport] Sorting {len(raw_basic_blocks)} basic blocks by address...")
    raw_basic_blocks.sort(key=lambda x: x[0])

    basic_blocks = []         # final sorted list of ProtobufWriter
    bb_addr_to_index = {}     # bb_start_ea -> global index in sorted list

    for bb_start_ea, bb_insn_indices in raw_basic_blocks:
        bb_proto = ProtobufWriter()
        ir = ProtobufWriter()
        ir.write_int32(IR_BEGIN, bb_insn_indices[0])
        if len(bb_insn_indices) > 1:
            ir.write_int32(IR_END, bb_insn_indices[-1] + 1)
        bb_proto.write_submessage(BB_INDEX_RANGE, ir)

        bb_addr_to_index[bb_start_ea] = len(basic_blocks)
        basic_blocks.append(bb_proto)

    # ── Build flow graphs with correct sorted BB indices ─────────────
    flow_graphs = []
    for func_ea, local_bb_addrs, fg_edges in raw_flow_graphs:
        fg = ProtobufWriter()

        # Write BB indices (sorted by address within this function)
        sorted_local_addrs = sorted(local_bb_addrs)
        for addr in sorted_local_addrs:
            idx = bb_addr_to_index.get(addr)
            if idx is not None:
                fg.write_uint32(FG_BB_INDEX, idx)

        # Entry basic block
        entry_idx = bb_addr_to_index.get(func_ea)
        if entry_idx is not None:
            fg.write_uint32(FG_ENTRY_BB_INDEX, entry_idx)

        # Edges
        for src_ea, tgt_ea, etype in fg_edges:
            src_idx = bb_addr_to_index.get(src_ea)
            tgt_idx = bb_addr_to_index.get(tgt_ea)
            if src_idx is not None and tgt_idx is not None:
                edge = ProtobufWriter()
                edge.write_uint32(FGE_SRC, src_idx)
                edge.write_uint32(FGE_TGT, tgt_idx)
                edge.write_uint32(FGE_TYPE, etype)
                fg.write_submessage(FG_EDGE, edge)

        flow_graphs.append(fg)

    # ── Build call graph edges ───────────────────────────────────────
    for func_ea in func_list:
        src_vtx = func_addr_to_vertex.get(func_ea)
        if src_vtx is None:
            continue
        for xref in idautils.XrefsFrom(func_ea, ida_xref.XREF_ALL):
            if xref.type in (ida_xref.fl_CF, ida_xref.fl_CN):
                tgt_vtx = func_addr_to_vertex.get(xref.to)
                if tgt_vtx is not None and tgt_vtx != src_vtx:
                    edge = ProtobufWriter()
                    edge.write_uint32(CGE_SRC, src_vtx)
                    edge.write_uint32(CGE_TGT, tgt_vtx)
                    cg_edges.append(edge)

    # Also check call targets from instructions
    for ea, inst_proto in instructions:
        src_func = ida_funcs.get_func(ea)
        if not src_func:
            continue
        src_vtx = func_addr_to_vertex.get(src_func.start_ea)
        if src_vtx is None:
            continue
        for xref in idautils.XrefsFrom(ea, 0):
            if xref.type in (ida_xref.fl_CF, ida_xref.fl_CN):
                tgt_func = ida_funcs.get_func(xref.to)
                if tgt_func:
                    tgt_vtx = func_addr_to_vertex.get(tgt_func.start_ea)
                    if tgt_vtx is not None and tgt_vtx != src_vtx:
                        edge = ProtobufWriter()
                        edge.write_uint32(CGE_SRC, src_vtx)
                        edge.write_uint32(CGE_TGT, tgt_vtx)
                        cg_edges.append(edge)

    # Deduplicate call graph edges
    seen_edges = set()
    unique_cg_edges = []
    for e in cg_edges:
        key = bytes(e.data)
        if key not in seen_edges:
            seen_edges.add(key)
            unique_cg_edges.append(e)
    cg_edges = unique_cg_edges

    print(f"[BinExport] Collected: {len(instructions)} instructions, "
          f"{len(basic_blocks)} basic blocks, {len(flow_graphs)} flow graphs, "
          f"{len(cg_vertices)} functions, {len(cg_edges)} call edges")

    # ── Write expressions ────────────────────────────────────────────
    for expr in expressions:
        be.write_submessage(EXPRESSION, expr)

    # ── Write operands ───────────────────────────────────────────────
    for oper in operands:
        be.write_submessage(OPERAND, oper)

    # ── Write mnemonics ──────────────────────────────────────────────
    for mnem, _ in sorted(mnemonic_map.items(), key=lambda x: x[1]):
        m = ProtobufWriter()
        m.write_string(MNEM_NAME, mnem)
        be.write_submessage(MNEMONIC, m)

    # ── Write instructions ───────────────────────────────────────────
    for _, inst in instructions:
        be.write_submessage(INSTRUCTION, inst)

    # ── Write basic blocks ───────────────────────────────────────────
    for bb in basic_blocks:
        be.write_submessage(BASIC_BLOCK, bb)

    # ── Write flow graphs ────────────────────────────────────────────
    for fg in flow_graphs:
        be.write_submessage(FLOW_GRAPH, fg)

    # ── Write call graph ─────────────────────────────────────────────
    cg = ProtobufWriter()
    for vtx in cg_vertices:
        cg.write_submessage(CG_VERTEX, vtx)
    for edge in cg_edges:
        cg.write_submessage(CG_EDGE, edge)
    be.write_submessage(CALL_GRAPH, cg)

    # ── Write sections ───────────────────────────────────────────────
    for seg_idx in range(ida_segment.get_segm_qty()):
        seg = ida_segment.getnseg(seg_idx)
        if seg:
            sec = ProtobufWriter()
            sec.write_uint64(SEC_ADDRESS, seg.start_ea)
            sec.write_uint64(SEC_SIZE, seg.size())
            sec.write_bool(SEC_FLAG_R, bool(seg.perm & ida_segment.SFL_LOADER))
            sec.write_bool(SEC_FLAG_W, bool(seg.perm & 2))  # SEGPERM_WRITE
            sec.write_bool(SEC_FLAG_X, bool(seg.perm & 1))  # SEGPERM_EXEC
            be.write_submessage(SECTION, sec)

    return be.data


# ── Main ─────────────────────────────────────────────────────────────
data = generate_binexport2()

output = Path(output_path)
output.parent.mkdir(parents=True, exist_ok=True)
with open(output_path, "wb") as f:
    f.write(data)

elapsed = time.time() - start_time
print(f"[BinExport] Written {len(data)} bytes to {output_path} in {elapsed:.2f}s")

try:
    idc.qexit(0)
except NameError:
    sys.exit(0)
