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

class FunctionType extends @function_type, Type {
  Type getReturnType() { function_type_returns(this, result) }
  FunctionTypeParameter getParameter(int index) {
    function_type_parameters(result, this, index, _, _)
  }
}
class EnumType extends @enum_type, Type {
  EnumMember getMember(int index) { enum_members(result, this, index, _, _) }
}
class FunctionTypeParameter extends @function_type_parameter {
  FunctionTypeParameter() { function_type_parameters(this, _, _, _, _) }
  FunctionType getFunctionType() { function_type_parameters(this, result, _, _, _) }
  int getIndex() { function_type_parameters(this, _, result, _, _) }
  string getName() { function_type_parameters(this, _, _, result, _) }
  Type getType() { function_type_parameters(this, _, _, _, result) }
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
  string getAddress() { result = this.getNodeAddress().getValue() }
  PseudocodeNode getParent() { pseudocode_parent_edges(result, this, _, _) }
  PseudocodeNode getChild(int index) { pseudocode_parent_edges(this, result, index, _) }
  PseudocodeNode getChildByRole(string role) {
    pseudocode_parent_edges(this, result, _, role)
  }
  string getChildRole() { pseudocode_parent_edges(_, this, _, result) }
  int getLabel() { pseudocode_node_labels(this, result) }
  string toString() { result = this.getIndex().toString() }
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
  Files::Address getExpressionAddress() { result = this.getNode().getNodeAddress() }
  string getAddress() { result = this.getNode().getAddress() }
  LocalVariable getReferencedVariable() { pseudocode_variable_references(this, result) }
  PseudocodeExpression getCallArgument(int index) {
    pseudocode_call_arguments(this, result, index)
  }
  predicate isCall() { this = any(@pseudo_call_expression call) }
  string toString() { result = this.getText() }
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

class ObjectExpression extends @pseudo_object_expression, PseudocodeExpression {
  Files::Address getTargetAddress() { pseudocode_objects(this, result, _) }
  string getName() { pseudocode_objects(this, _, result) }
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
