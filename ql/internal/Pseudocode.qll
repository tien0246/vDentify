/** Decompiled ctree nodes, types, variables, and structural relations. */

private import internal.Files as Files
private import internal.Assembly as Assembly

class Type extends @type {
  Type() { types(this, _, _, _, _, _) }
  Files::File getFile() { types(this, result, _, _, _, _) }
  string getName() { types(this, _, result, _, _, _) }
  string getSpelling() { types(this, _, _, result, _, _) }
  int getKindCode() { types(this, _, _, _, result, _) }
  int getSize() { types(this, _, _, _, _, result) }
  predicate isUnknown() { this.getKindCode() = 0 }
  predicate isConst() { type_qualifiers(this, 1, _) }
  predicate isVolatile() { type_qualifiers(this, _, 1) }
  string toString() { result = this.getSpelling() }
}

class VoidType extends @void_type, Type { }
class PointerType extends @pointer_type, Type {
  Type getTargetType() { pointer_type_targets(this, result) }
}
class ArrayType extends @array_type, Type {
  Type getElementType() { array_type_elements(this, result, _) }
  int getLength() { array_type_elements(this, _, result) }
}
class FunctionType extends @function_type, Type {
  Type getReturnType() { function_type_returns(this, result) }
  FunctionTypeParameter getParameter(int index) {
    function_type_parameters(result, this, index, _, _)
  }
}
class StructType extends @struct_type, Type { }
class UnionType extends @union_type, Type { }
class EnumType extends @enum_type, Type {
  EnumMember getMember(int index) { enum_members(result, this, index, _, _) }
}
class BooleanType extends @boolean_type, Type { }
class BitfieldType extends @bitfield_type, Type { }
class FloatingType extends @floating_type, Type { }
class IntegerType extends @integer_type, Type { }
class OtherType extends @other_type, Type { }

class FunctionTypeParameter extends @function_type_parameter {
  FunctionTypeParameter() { function_type_parameters(this, _, _, _, _) }
  FunctionType getFunctionType() { function_type_parameters(this, result, _, _, _) }
  int getIndex() { function_type_parameters(this, _, result, _, _) }
  string getName() { function_type_parameters(this, _, _, result, _) }
  Type getType() { function_type_parameters(this, _, _, _, result) }
  string toString() { result = this.getName() }
}

class TypeMember extends @type_member {
  TypeMember() { type_members(this, _, _, _, _, _, _) }
  Type getOwner() { type_members(this, result, _, _, _, _, _) }
  int getIndex() { type_members(this, _, result, _, _, _, _) }
  string getName() { type_members(this, _, _, result, _, _, _) }
  Type getType() { type_members(this, _, _, _, result, _, _) }
  int getOffset() { type_members(this, _, _, _, _, result, _) }
  int getSize() { type_members(this, _, _, _, _, _, result) }
  predicate isBitfield() { bitfield_members(this, _, _) }
  int getBitOffset() { bitfield_members(this, result, _) }
  int getBitSize() { bitfield_members(this, _, result) }
  string toString() { result = this.getName() }
}

class EnumMember extends @enum_member {
  EnumMember() { enum_members(this, _, _, _, _) }
  EnumType getEnumType() { enum_members(this, result, _, _, _) }
  int getIndex() { enum_members(this, _, result, _, _) }
  string getName() { enum_members(this, _, _, result, _) }
  string getValue() { enum_members(this, _, _, _, result) }
  string toString() { result = this.getName() }
}

class LocalVariable extends @local_variable {
  LocalVariable() { local_variables(this, _, _, _, _, _, _, _) }
  Assembly::Function getFunction() { local_variables(this, result, _, _, _, _, _, _) }
  int getIndex() { local_variables(this, _, result, _, _, _, _, _) }
  string getName() { local_variables(this, _, _, result, _, _, _, _) }
  Type getType() { local_variables(this, _, _, _, result, _, _, _) }
  int getWidth() { local_variables(this, _, _, _, _, result, _, _) }
  string getKind() { local_variables(this, _, _, _, _, _, result, _) }
  string getLocationKind() { local_variables(this, _, _, _, _, _, _, result) }
  Files::Address getDefinitionAddress() { local_variable_definitions(this, result, _) }
  int getDefinitionBlockSerial() { local_variable_definitions(this, _, result) }
  predicate isArgument() { this.getKind() = "argument" }
  predicate isResult() { this.getKind() = "result" }
  int getArgumentIndex() { function_arguments(_, this, result) }
  int getStackOffset() { local_variable_stack_locations(this, result) }
  int getRegisterNumber() { local_variable_register_locations(this, result, _) }
  int getRegisterOffset() { local_variable_register_locations(this, _, result) }
  int getFirstRegister() { local_variable_register_pairs(this, result, _) }
  int getSecondRegister() { local_variable_register_pairs(this, _, result) }
  int getRelativeRegister() {
    local_variable_register_relative_locations(this, result, _)
  }
  int getRelativeOffset() {
    local_variable_register_relative_locations(this, _, result)
  }
  Files::Address getStaticAddress() {
    local_variable_static_locations(this, result)
  }
  string toString() { result = this.getName() }
}

module TypeModel {
  FunctionType getFunctionType(Assembly::Function function) {
    function_types(function, result)
  }

  LocalVariable getArgument(Assembly::Function function, int index) {
    function_arguments(function, result, index)
  }
}

class PseudocodeNode extends @pseudocode_node {
  PseudocodeNode() { pseudocode_node_info(this, _, _) }
  Assembly::Function getFunction() { pseudocode_node_info(this, result, _) }
  int getIndex() { pseudocode_node_info(this, _, result) }
  Files::Address getNodeAddress() { pseudocode_node_addresses(this, result) }
  Files::Location getLocation() { pseudocode_node_locations(this, result) }
  string getAddress() { result = this.getNodeAddress().getValue() }
  PseudocodeNode getParent() { pseudocode_parent_edges(result, this, _, _) }
  PseudocodeNode getChild(int index) { pseudocode_parent_edges(this, result, index, _) }
  PseudocodeNode getChildByRole(string role) {
    pseudocode_parent_edges(this, result, _, role)
  }
  string getChildRole() { pseudocode_parent_edges(_, this, _, result) }
  int getLabel() { pseudocode_node_labels(this, result) }
  string getTrait() { pseudocode_node_traits(this, result) }
  string toString() { result = this.getIndex().toString() }
}

class PseudocodeInstruction extends @pseudocode_instruction {
  PseudocodeInstruction() { pseudocode_instructions(this, _, _) }
  PseudocodeNode getNode() { result = this }
  Assembly::Function getFunction() { result = this.getNode().getFunction() }
  int getIndex() { result = this.getNode().getIndex() }
  int getOpcode() { pseudocode_instructions(this, result, _) }
  string getOp() { pseudocode_instructions(this, _, result) }
  Files::Location getLocation() { result = this.getNode().getLocation() }
  Files::Address getInstructionAddress() { result = this.getNode().getNodeAddress() }
  string getAddress() { result = this.getNode().getAddress() }
  PseudocodeInstruction getASuccessor() {
    pseudocode_cfg_edges(_, this, result, _)
  }
  PseudocodeInstruction getAPredecessor() {
    pseudocode_cfg_edges(_, result, this, _)
  }
  predicate isEntry() { function_pseudocode_entries(this.getFunction(), this) }
  string getACaseValue() { pseudocode_case_values(this, result) }
  predicate isDefaultCase() { pseudocode_default_cases(this) }
  string toString() { result = this.getOp() }
}

class PseudocodeCfgEdge extends @pseudocode_cfg_edge {
  PseudocodeCfgEdge() { pseudocode_cfg_edges(this, _, _, _) }
  PseudocodeInstruction getPredecessor() {
    pseudocode_cfg_edges(this, result, _, _)
  }
  PseudocodeInstruction getSuccessor() {
    pseudocode_cfg_edges(this, _, result, _)
  }
  string getKind() { pseudocode_cfg_edges(this, _, _, result) }
  string toString() { result = this.getKind() }
}

class PseudocodeExpression extends @pseudocode_expression {
  PseudocodeExpression() { pseudocode_expressions(this, _, _, _, _) }
  PseudocodeNode getNode() { result = this }
  Assembly::Function getFunction() { result = this.getNode().getFunction() }
  int getIndex() { result = this.getNode().getIndex() }
  int getOpcode() { pseudocode_expressions(this, result, _, _, _) }
  string getOp() { pseudocode_expressions(this, _, result, _, _) }
  string getText() { pseudocode_expressions(this, _, _, result, _) }
  Type getType() { pseudocode_expressions(this, _, _, _, result) }
  Files::Location getLocation() { result = this.getNode().getLocation() }
  Files::Address getExpressionAddress() { result = this.getNode().getNodeAddress() }
  string getAddress() { result = this.getNode().getAddress() }
  LocalVariable getReferencedVariable() { pseudocode_variable_references(this, result) }
  PseudocodeExpression getCallArgument(int index) {
    pseudocode_call_arguments(this, result, index)
  }
  predicate isCall() { this = any(@pseudo_call_expression call) }
  string toString() { result = this.getText() }
}

class AssignmentExpression extends @pseudo_assignment_expression, PseudocodeExpression {
  PseudocodeExpression getTarget() { result = this.getNode().getChildByRole("target") }
  PseudocodeExpression getValue() { result = this.getNode().getChildByRole("value") }
}

class SimpleAssignmentExpression extends @pseudo_assign_expression, AssignmentExpression { }

class CompoundAssignmentExpression extends
  @pseudo_compound_assignment_expression, AssignmentExpression
{ }

class BinaryExpression extends @pseudo_binary_expression, PseudocodeExpression {
  PseudocodeExpression getLeftOperand() {
    result = this.getNode().getChildByRole("left")
  }
  PseudocodeExpression getRightOperand() {
    result = this.getNode().getChildByRole("right")
  }
}

class UnaryExpression extends @pseudo_unary_expression, PseudocodeExpression {
  PseudocodeExpression getOperand() {
    result = this.getNode().getChildByRole("operand")
  }
}

class TernaryExpression extends @pseudo_ternary_expression, PseudocodeExpression {
  PseudocodeExpression getCondition() {
    result = this.getNode().getChildByRole("condition")
  }
  PseudocodeExpression getThenExpression() {
    result = this.getNode().getChildByRole("then")
  }
  PseudocodeExpression getElseExpression() {
    result = this.getNode().getChildByRole("else")
  }
}

class UpdateExpression extends @pseudo_update_expression, PseudocodeExpression {
  PseudocodeExpression getOperand() {
    result = this.getNode().getChildByRole("operand")
  }
}

class CallExpression extends @pseudo_call_expression, PseudocodeExpression {
  PseudocodeExpression getCalleeExpression() {
    result = this.getNode().getChildByRole("callee")
  }
  PseudocodeExpression getArgument(int index) {
    pseudocode_call_arguments(this, result, index)
  }
  Type getFormalArgumentType(int index) {
    pseudocode_call_argument_types(this, index, result)
  }
  Files::Address getTargetAddress() { pseudocode_call_targets(this, result) }
  Assembly::Function getCallee() { pseudocode_call_callees(this, result) }
  Assembly::Instruction getInstruction() {
    pseudocode_call_instructions(this, result)
  }
  predicate isResolved() { exists(this.getCallee()) }
}

class VariableExpression extends @pseudo_variable_expression, PseudocodeExpression {
  LocalVariable getVariable() { pseudocode_variable_references(this, result) }
}

class NumberExpression extends @pseudo_number_expression, PseudocodeExpression {
  string getSignedValue() { pseudocode_numbers(this, result, _) }
  string getUnsignedValue() { pseudocode_numbers(this, _, result) }
}

class StringExpression extends @pseudo_string_expression, PseudocodeExpression {
  string getValue() { pseudocode_strings(this, result) }
}

class ObjectExpression extends @pseudo_object_expression, PseudocodeExpression {
  Files::Address getTargetAddress() { pseudocode_objects(this, result, _) }
  string getName() { pseudocode_objects(this, _, result) }
}

class HelperExpression extends @pseudo_helper_expression, PseudocodeExpression {
  string getName() { pseudocode_helpers(this, result) }
}

class MemberAccessExpression extends
  @pseudo_member_access_expression, PseudocodeExpression
{
  PseudocodeExpression getBase() { result = this.getNode().getChildByRole("base") }
  int getMemberOffset() { pseudocode_member_accesses(this, result) }
}

class PointerAccessExpression extends
  @pseudo_pointer_access_expression, PseudocodeExpression
{
  int getAccessSize() { pseudocode_pointer_accesses(this, result) }
}

class IndexExpression extends @pseudo_index_expression, PseudocodeExpression {
  PseudocodeExpression getBase() { result = this.getNode().getChildByRole("base") }
  PseudocodeExpression getIndexExpression() {
    result = this.getNode().getChildByRole("index")
  }
}

class IfInstruction extends @pseudo_if_instruction, PseudocodeInstruction {
  PseudocodeExpression getCondition() {
    result = this.getNode().getChildByRole("condition")
  }
  PseudocodeInstruction getThen() { result = this.getNode().getChildByRole("then") }
  PseudocodeInstruction getElse() { result = this.getNode().getChildByRole("else") }
}

class LoopInstruction extends @pseudo_loop_instruction, PseudocodeInstruction {
  PseudocodeExpression getCondition() {
    result = this.getNode().getChildByRole("condition")
  }
  PseudocodeInstruction getBody() { result = this.getNode().getChildByRole("body") }
}

class ReturnInstruction extends @pseudo_return_instruction, PseudocodeInstruction {
  PseudocodeExpression getValue() { result = this.getNode().getChildByRole("value") }
}

class GotoInstruction extends @pseudo_goto_instruction, PseudocodeInstruction {
  PseudocodeInstruction getTarget() { pseudocode_goto_targets(this, result) }
}
