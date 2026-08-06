import logging
from typing import ClassVar

from ida_domain.functions import DecompilerError
from ida_domain.pseudocode import (
    DecompilationFlags,
    PseudocodeExpressionOp,
    PseudocodeInstructionOp,
)
from ida_typeinf import (
    ALOC_CUSTOM,
    ALOC_DIST,
    ALOC_NONE,
    ALOC_REG1,
    ALOC_REG2,
    ALOC_RREL,
    ALOC_STACK,
    ALOC_STATIC,
)

from ..argument_positions import signature_positions
from .base import BaseExtractor

logger = logging.getLogger(__name__)


class DecompiledCodeExtractor(BaseExtractor):
    """Extracts decompiled text, ctree structure, types, and local variables."""

    LOCATION_KINDS: ClassVar[dict[int, str]] = {
        ALOC_NONE: "none",
        ALOC_STACK: "stack",
        ALOC_DIST: "scattered",
        ALOC_REG1: "register",
        ALOC_REG2: "register_pair",
        ALOC_RREL: "register_relative",
        ALOC_STATIC: "static",
        ALOC_CUSTOM: "custom",
    }

    def extract(self):
        logger.info(f"Extracting decompiled code from {self.source_file}")

        total_functions = len(self.context["function_addresses"])
        completed_functions = 0
        next_progress_milestone = 10

        for func in self.iter_functions():
            func_id = self.trap.define_label(
                self.eid('func', func.start_ea)
            )

            try:
                pseudocode = self.db.pseudocode.decompile(
                    func,
                    flags=DecompilationFlags.NO_CACHE,
                )
            except DecompilerError as error:
                logger.warning(
                    f"Could not decompile function {func.start_ea:#x}: {error}"
                )
                self._write_analysis_status(
                    func,
                    func_id,
                    status="failure",
                    error_kind=type(error).__name__,
                    message=str(error),
                )
                completed_functions += 1
                next_progress_milestone = self._log_progress(
                    completed_functions,
                    total_functions,
                    next_progress_milestone,
                )
                continue

            function_type = pseudocode.get_func_type()
            if function_type is not None and not function_type.empty():
                self.trap.write_tuple(
                    "function_types", func_id, self.type_id(function_type)
                )

            decompiled_code_lines = pseudocode.to_text()
            line_offset = self._write_decompiled_text(
                func, func_id, decompiled_code_lines
            )

            variable_ids = self._extract_variables(
                pseudocode, func, func_id, function_type
            )
            instructions = list(pseudocode.walk_instructions())
            expressions = list(pseudocode.walk_expressions())
            node_ids = {}
            instruction = None
            expression = None

            for instruction in instructions:
                node_id = self._write_node(
                    func, func_id, pseudocode, instruction,
                    instruction.raw_insn, line_offset,
                    decompiled_code_lines,
                )
                node_ids[instruction.index] = node_id
                self.trap.write_tuple(
                    "pseudocode_instructions",
                    node_id,
                    instruction.op.value,
                    instruction.op.name,
                )

            for expression in expressions:
                node_id = self._write_node(
                    func, func_id, pseudocode, expression,
                    expression.raw_expr, line_offset,
                    decompiled_code_lines,
                )
                node_ids[expression.index] = node_id
                self.trap.write_tuple(
                    "pseudocode_expressions",
                    node_id,
                    expression.op.value,
                    expression.op.name,
                    expression.to_text(),
                    self.type_id(expression.type_info),
                )

            self.trap.write_tuple(
                "function_pseudocode_entries", func_id,
                node_ids[pseudocode.body.index],
            )

            for instruction in instructions:
                self._write_instruction_details(
                    instruction, node_ids
                )

            for expression in expressions:
                expression_id = node_ids[expression.index]
                if expression.is_variable:
                    variable_index = expression.variable_index
                    if variable_index in variable_ids:
                        self.trap.write_tuple(
                            "pseudocode_variable_references",
                            expression_id,
                            variable_ids[variable_index],
                        )

                self._write_expression_details(
                    func, expression, expression_id, node_ids
                )

            self._write_parent_edges(
                pseudocode, instructions, expressions, node_ids
            )
            self._write_cfg(func, instructions, node_ids)
            self._write_analysis_status(
                func,
                func_id,
                status="success",
                error_kind="",
                message="",
            )
            expressions.clear()
            instructions.clear()
            node_ids.clear()
            del expression, instruction, pseudocode
            completed_functions += 1
            next_progress_milestone = self._log_progress(
                completed_functions,
                total_functions,
                next_progress_milestone,
            )

    def _log_progress(self, completed, total, next_milestone):
        if total == 0:
            return next_milestone

        completed_percent = completed * 100 // total
        while next_milestone <= completed_percent:
            logger.info(
                "Pseudocode extraction from %s: %d%% (%d/%d functions)",
                self.source_file,
                next_milestone,
                completed,
                total,
            )
            next_milestone += 10
        return next_milestone

    def _write_analysis_status(
        self, func, func_id, *, status, error_kind, message
    ):
        status_id = self.trap.define_label(
            self.eid("analysis_status", func.start_ea, "decompile")
        )
        self.trap.write_tuple(
            "function_analysis_status",
            status_id,
            func_id,
            "decompile",
            status,
            error_kind,
            message,
        )

    def _write_decompiled_text(self, func, func_id, lines):
        line_offset = self.context['pseudocode_writer'].write_block(lines)

        if not lines:
            return line_offset

        code_id = self.trap.define_label(self.eid('decomp', func.start_ea))
        self.trap.write_tuple(
            "decompiled_code", code_id, func_id, "\n".join(lines)
        )
        location_id = self.trap.define_label(
            self.eid('location', 'decompiled_code', func.start_ea)
        )
        self.trap.write_tuple(
            "locations", location_id, self.context['pseudocode_file_id'],
            line_offset + 1, 1, line_offset + len(lines),
            len(lines[-1]) + 1,
        )
        self.trap.write_tuple(
            "decompiled_code_locations", code_id, location_id
        )
        return line_offset

    def _write_node(
        self, func, func_id, pseudocode, item, raw_item,
        line_offset, lines,
    ):
        node_id = self.trap.define_label(
            self.eid('pseudocode_node', func.start_ea, item.index)
        )
        self.trap.write_tuple(
            "pseudocode_node_info",
            node_id,
            func_id,
            item.index,
        )
        address_id = self.address_id(item.ea)
        if address_id != 0:
            self.trap.write_tuple(
                "pseudocode_node_addresses", node_id, address_id
            )
        if item.label_num >= 0:
            self.trap.write_tuple(
                "pseudocode_node_labels", node_id, item.label_num
            )

        coordinates = pseudocode.raw_cfunc.find_item_coords(raw_item)
        if coordinates is not None:
            column, line = coordinates
            if column is not None and line is not None and 0 <= line < len(lines):
                location_id = self.trap.define_label(
                    self.eid(
                        'location', 'pseudocode_node',
                        func.start_ea, item.index,
                    )
                )
                self.trap.write_tuple(
                    "locations", location_id,
                    self.context['pseudocode_file_id'],
                    line_offset + line + 1, column + 1,
                    line_offset + line + 1, len(lines[line]) + 1,
                )
                self.trap.write_tuple(
                    "pseudocode_node_locations", node_id, location_id
                )
        return node_id

    def _write_instruction_details(self, instruction, node_ids):
        if instruction.op == PseudocodeInstructionOp.SWITCH:
            for case in instruction.switch_details.cases:
                case_id = node_ids[case.body.index]
                if case.is_default:
                    self.trap.write_tuple(
                        "pseudocode_default_cases", case_id
                    )
                else:
                    for value in case.values:
                        self.trap.write_tuple(
                            "pseudocode_case_values", case_id, str(value)
                        )

    def _write_expression_details(self, func, expression, expression_id, node_ids):
        if expression.op == PseudocodeExpressionOp.NUM:
            number = expression.number
            self.trap.write_tuple(
                "pseudocode_numbers", expression_id,
                str(number.value), str(number.unsigned_value),
            )
        elif expression.op == PseudocodeExpressionOp.STR:
            self.trap.write_tuple(
                "pseudocode_strings", expression_id,
                expression.string or "",
            )
        elif expression.op == PseudocodeExpressionOp.OBJ:
            address_id = self.address_id(expression.obj_ea)
            if address_id != 0:
                self.trap.write_tuple(
                    "pseudocode_objects", expression_id, address_id,
                    expression.obj_name or "",
                )
        elif expression.op == PseudocodeExpressionOp.HELPER:
            self.trap.write_tuple(
                "pseudocode_helpers", expression_id,
                expression.helper_name or "",
            )
        elif expression.op in (
            PseudocodeExpressionOp.MEMREF,
            PseudocodeExpressionOp.MEMPTR,
        ):
            self.trap.write_tuple(
                "pseudocode_member_accesses", expression_id,
                expression.member_offset,
            )

        if expression.op in (
            PseudocodeExpressionOp.PTR,
            PseudocodeExpressionOp.MEMPTR,
        ):
            self.trap.write_tuple(
                "pseudocode_pointer_accesses", expression_id,
                expression.ptr_size,
            )

        if expression.op == PseudocodeExpressionOp.CALL:
            if expression.ea in self.context['instruction_addresses']:
                instruction_id = self.trap.define_label(
                    self.eid("insn", expression.ea)
                )
                self.trap.write_tuple(
                    "pseudocode_call_instructions", expression_id,
                    instruction_id,
                )
            for argument_index, argument in enumerate(expression.call_args):
                argument_id = node_ids[argument.expression.index]
                self.trap.write_tuple(
                    "pseudocode_call_arguments", expression_id,
                    argument_id, argument_index,
                )
                self.trap.write_tuple(
                    "pseudocode_call_argument_types", expression_id,
                    argument_index, self.type_id(argument.formal_type),
                )

            callee = expression.x
            if callee.op == PseudocodeExpressionOp.OBJ:
                target_address = self.address_id(callee.obj_ea)
                if target_address != 0:
                    self.trap.write_tuple(
                        "pseudocode_call_targets", expression_id,
                        target_address,
                    )
                target_function = self.function_at(callee.obj_ea)
                if (
                    target_function is not None and
                    target_function.start_ea
                    in self.context['function_addresses']
                ):
                    self.trap.write_tuple(
                        "pseudocode_call_callees", expression_id,
                        self.trap.define_label(
                            self.eid('func', target_function.start_ea)
                        ),
                    )

    def _write_parent_edges(self, pseudocode, instructions, expressions, node_ids):
        edges = {}
        for parent in instructions:
            for child_index, (child, role) in enumerate(
                self._instruction_children(parent)
            ):
                edges[child.index] = (parent.index, child_index, role)
        for parent in expressions:
            for child_index, (child, role) in enumerate(
                self._expression_children(parent)
            ):
                edges[child.index] = (parent.index, child_index, role)

        generic_counts = {}
        for item in instructions + expressions:
            if item.index in edges:
                continue
            parent = pseudocode.find_parent_of(item)
            if parent is None or parent.index not in node_ids:
                continue
            child_index = generic_counts.get(parent.index, 0)
            generic_counts[parent.index] = child_index + 1
            edges[item.index] = (parent.index, child_index, "child")

        for child, (parent, child_index, role) in edges.items():
            self.trap.write_tuple(
                "pseudocode_parent_edges", node_ids[parent],
                node_ids[child], child_index, role,
            )

        labels = {
            instruction.label_num: instruction
            for instruction in instructions
            if instruction.label_num >= 0
        }
        for instruction in instructions:
            if instruction.op == PseudocodeInstructionOp.GOTO:
                target = labels.get(instruction.goto_details.label_num)
                if target is not None:
                    self.trap.write_tuple(
                        "pseudocode_goto_targets",
                        node_ids[instruction.index], node_ids[target.index],
                    )

    def _write_cfg(self, func, instructions, node_ids):
        instruction_by_index = {
            instruction.index: instruction for instruction in instructions
        }
        labels = {
            instruction.label_num: instruction
            for instruction in instructions
            if instruction.label_num >= 0
        }
        edges = set()

        def add_edge(predecessor, successor, kind):
            if successor is not None:
                edges.add((predecessor.index, successor.index, kind))

        def build(instruction, follow, break_target, continue_target):
            op = instruction.op
            if op == PseudocodeInstructionOp.BLOCK:
                statements = list(instruction.block)
                if not statements:
                    add_edge(instruction, follow, "next")
                    return
                add_edge(instruction, statements[0], "entry")
                for index, statement in enumerate(statements):
                    next_statement = (
                        statements[index + 1]
                        if index + 1 < len(statements)
                        else follow
                    )
                    build(
                        statement, next_statement,
                        break_target, continue_target,
                    )
                return

            if op == PseudocodeInstructionOp.IF:
                details = instruction.if_details
                add_edge(instruction, details.then_branch, "true")
                build(
                    details.then_branch, follow,
                    break_target, continue_target,
                )
                if details.else_branch is not None:
                    add_edge(instruction, details.else_branch, "false")
                    build(
                        details.else_branch, follow,
                        break_target, continue_target,
                    )
                else:
                    add_edge(instruction, follow, "false")
                return

            if op in (
                PseudocodeInstructionOp.FOR,
                PseudocodeInstructionOp.WHILE,
                PseudocodeInstructionOp.DO,
            ):
                if op == PseudocodeInstructionOp.FOR:
                    body = instruction.for_details.body
                elif op == PseudocodeInstructionOp.WHILE:
                    body = instruction.while_details.body
                else:
                    body = instruction.do_details.body
                add_edge(instruction, body, "loop_body")
                add_edge(instruction, follow, "loop_exit")
                build(body, instruction, follow, instruction)
                return

            if op == PseudocodeInstructionOp.SWITCH:
                cases = [case.body for case in instruction.switch_details.cases]
                if not cases:
                    add_edge(instruction, follow, "switch_exit")
                    return
                for case in cases:
                    add_edge(instruction, case, "case")
                for index, case in enumerate(cases):
                    next_case = (
                        cases[index + 1]
                        if index + 1 < len(cases)
                        else follow
                    )
                    build(case, next_case, follow, continue_target)
                return

            if op == PseudocodeInstructionOp.BREAK:
                add_edge(instruction, break_target, "break")
                return
            if op == PseudocodeInstructionOp.CONTINUE:
                add_edge(instruction, continue_target, "continue")
                return
            if op in (
                PseudocodeInstructionOp.RETURN,
                PseudocodeInstructionOp.THROW,
            ):
                return
            if op == PseudocodeInstructionOp.GOTO:
                add_edge(
                    instruction,
                    labels.get(instruction.goto_details.label_num),
                    "goto",
                )
                return
            if op == PseudocodeInstructionOp.TRY:
                statements = list(instruction.try_details.body)
                if statements:
                    add_edge(instruction, statements[0], "try")
                    for index, statement in enumerate(statements):
                        next_statement = (
                            statements[index + 1]
                            if index + 1 < len(statements)
                            else follow
                        )
                        build(
                            statement, next_statement,
                            break_target, continue_target,
                        )
                else:
                    add_edge(instruction, follow, "next")
                return

            add_edge(instruction, follow, "next")

        roots = [
            instruction for instruction in instructions
            if instruction.index not in {
                child.index
                for parent in instructions
                for child, _ in self._instruction_children(parent)
                if child.index in instruction_by_index
            }
        ]
        for root in roots:
            build(root, None, None, None)

        for predecessor, successor, kind in sorted(edges):
            edge_id = self.trap.define_label(
                self.eid(
                    'pseudocode_cfg_edge', func.start_ea,
                    predecessor, successor, kind,
                )
            )
            self.trap.write_tuple(
                "pseudocode_cfg_edges", edge_id,
                node_ids[predecessor], node_ids[successor], kind,
            )

    @staticmethod
    def _expression_children(expression):
        children = []
        if expression.x is not None:
            if expression.op == PseudocodeExpressionOp.CALL:
                role = "callee"
            elif expression.op.is_assignment:
                role = "target"
            elif expression.op in (
                PseudocodeExpressionOp.IDX,
                PseudocodeExpressionOp.MEMREF,
                PseudocodeExpressionOp.MEMPTR,
            ):
                role = "base"
            elif expression.op == PseudocodeExpressionOp.TERNARY:
                role = "condition"
            elif expression.op.is_unary or expression.op.is_prepost:
                role = "operand"
            else:
                role = "left"
            children.append((expression.x, role))
        if expression.y is not None:
            if expression.op.is_assignment:
                role = "value"
            elif expression.op == PseudocodeExpressionOp.IDX:
                role = "index"
            elif expression.op == PseudocodeExpressionOp.TERNARY:
                role = "then"
            else:
                role = "right"
            children.append((expression.y, role))
        if expression.z is not None:
            children.append((expression.z, "else"))
        if expression.op == PseudocodeExpressionOp.CALL:
            for argument in expression.call_args:
                children.append((argument.expression, "argument"))
        return children

    @staticmethod
    def _instruction_children(instruction):
        op = instruction.op
        if op == PseudocodeInstructionOp.BLOCK:
            return [(child, "statement") for child in instruction.block]
        if op == PseudocodeInstructionOp.EXPR:
            return [(instruction.expression, "expression")]
        if op == PseudocodeInstructionOp.IF:
            details = instruction.if_details
            children = [
                (details.condition, "condition"),
                (details.then_branch, "then"),
            ]
            if details.else_branch is not None:
                children.append((details.else_branch, "else"))
            return children
        if op == PseudocodeInstructionOp.FOR:
            details = instruction.for_details
            return [
                (details.init, "init"),
                (details.condition, "condition"),
                (details.step, "step"),
                (details.body, "body"),
            ]
        if op == PseudocodeInstructionOp.WHILE:
            details = instruction.while_details
            return [
                (details.condition, "condition"),
                (details.body, "body"),
            ]
        if op == PseudocodeInstructionOp.DO:
            details = instruction.do_details
            return [
                (details.body, "body"),
                (details.condition, "condition"),
            ]
        if op == PseudocodeInstructionOp.SWITCH:
            details = instruction.switch_details
            return (
                [(details.expression, "condition")] +
                [(case.body, "case") for case in details.cases]
            )
        if op == PseudocodeInstructionOp.RETURN:
            expression = instruction.return_details.expression
            if expression.op != PseudocodeExpressionOp.EMPTY:
                return [(expression, "value")]
        if op == PseudocodeInstructionOp.THROW:
            return [(instruction.throw_details.expression, "value")]
        if op == PseudocodeInstructionOp.TRY:
            return [
                (child, "body") for child in instruction.try_details.body
            ]
        return []

    def _extract_variables(self, pseudocode, func, func_id, function_type):
        argument_positions = self._argument_positions(function_type)
        unresolved_arguments = []
        variable_ids = {}
        for variable_index, variable in enumerate(pseudocode.local_variables):
            variable_id = self.trap.define_label(
                self.eid('local_variable', func.start_ea, variable_index)
            )
            variable_ids[variable_index] = variable_id

            if variable.is_arg:
                kind = "argument"
            elif variable.is_result:
                kind = "result"
            else:
                kind = "local"

            location_kind = self.LOCATION_KINDS[variable.location.atype()]

            self.trap.write_tuple(
                "local_variables",
                variable_id,
                func_id,
                variable_index,
                variable.name,
                self.type_id(variable.type_info),
                variable.width,
                kind,
                location_kind,
            )

            if variable.is_arg:
                position = argument_positions.get(
                    self._location_key(variable.location)
                )
                if position is None:
                    unresolved_arguments.append(
                        variable.name or f"lvar{variable_index}"
                    )
                else:
                    self.trap.write_tuple(
                        "function_arguments",
                        func_id,
                        variable_id,
                        position,
                    )

            self._extract_variable_location(variable_id, variable.location)

            definition_address = self.address_id(variable.definition_address)
            if definition_address != 0 and variable.definition_block >= 0:
                self.trap.write_tuple(
                    "local_variable_definitions",
                    variable_id,
                    definition_address,
                    variable.definition_block,
                )

        if unresolved_arguments:
            self._write_argument_status(func, func_id, unresolved_arguments)

        return variable_ids

    def _argument_positions(self, function_type):
        """Map each parameter's storage location to its position in the signature."""
        if function_type is None or function_type.empty():
            return {}
        if not function_type.is_func():
            return {}
        return signature_positions(
            self._location_key(argument.argloc)
            for argument in function_type.iter_func()
        )

    def _location_key(self, location):
        """Return a comparable identity for one argument location, or None.

        ``None`` means this location kind carries no identity this extractor can
        compare — a scattered or custom location — so a parameter held there cannot
        be matched to a local variable by storage.
        """
        atype = location.atype()
        if atype == ALOC_STACK:
            return ("stack", location.stkoff())
        if atype == ALOC_REG1:
            return ("register", location.reg1(), location.regoff())
        if atype == ALOC_REG2:
            return ("register_pair", location.reg1(), location.reg2())
        if atype == ALOC_RREL:
            relative = location.get_rrel()
            return ("register_relative", relative.reg, relative.off)
        if atype == ALOC_STATIC:
            return ("static", location.get_ea())
        return None

    def _write_argument_status(self, func, func_id, unresolved):
        """Record the arguments whose signature position could not be established.

        These variables get no ``function_arguments`` tuple, so a query asking for an
        argument position finds none instead of finding a wrong one. The status row is
        what tells the analyst the position is unavailable rather than absent.
        """
        status_id = self.trap.define_label(
            self.eid("analysis_status", func.start_ea, "function_arguments")
        )
        self.trap.write_tuple(
            "function_analysis_status",
            status_id,
            func_id,
            "function_arguments",
            "failure",
            "UnresolvedArgumentLocation",
            "no signature parameter matches the storage of: "
            + ", ".join(unresolved),
        )

    def _extract_variable_location(self, variable_id, location):
        handlers = {
            ALOC_STACK: self._write_stack_location,
            ALOC_REG1: self._write_register_location,
            ALOC_REG2: self._write_register_pair,
            ALOC_RREL: self._write_register_relative_location,
            ALOC_STATIC: self._write_static_location,
        }
        handler = handlers.get(location.atype())
        if handler is not None:
            handler(variable_id, location)

    def _write_stack_location(self, variable_id, location):
        self.trap.write_tuple(
            "local_variable_stack_locations", variable_id, location.stkoff()
        )

    def _write_register_location(self, variable_id, location):
        self.trap.write_tuple(
            "local_variable_register_locations",
            variable_id,
            location.reg1(),
            location.regoff(),
        )

    def _write_register_pair(self, variable_id, location):
        self.trap.write_tuple(
            "local_variable_register_pairs",
            variable_id,
            location.reg1(),
            location.reg2(),
        )

    def _write_register_relative_location(self, variable_id, location):
        relative = location.get_rrel()
        self.trap.write_tuple(
            "local_variable_register_relative_locations",
            variable_id,
            relative.reg,
            relative.off,
        )

    def _write_static_location(self, variable_id, location):
        address_id = self.address_id(location.get_ea())
        if address_id != 0:
            self.trap.write_tuple(
                "local_variable_static_locations", variable_id, address_id
            )
