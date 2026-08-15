/** Hex-Rays microcode CFG, instructions, and normalized operand values. */

private import internal.Files as Files
private import internal.Assembly as Assembly

class FunctionMicrocodeSummary extends @function_microcode_summary {
  FunctionMicrocodeSummary() { function_microcode_summaries(this, _, _, _, _, _, _, _) }
  Assembly::Function getFunction() {
    function_microcode_summaries(this, result, _, _, _, _, _, _)
  }
  string getDigest() { function_microcode_summaries(this, _, result, _, _, _, _, _) }
  string getMaturity() { function_microcode_summaries(this, _, _, result, _, _, _, _) }
  int getBlockCount() { function_microcode_summaries(this, _, _, _, result, _, _, _) }
  int getInstructionCount() {
    function_microcode_summaries(this, _, _, _, _, result, _, _)
  }
  predicate hasDetails() { function_microcode_summaries(this, _, _, _, _, _, 1, _) }
  int getDefUseEdgeCount() {
    function_microcode_summaries(this, _, _, _, _, _, _, result)
  }
  string toString() { result = this.getDigest() }
}

class MicrocodeKeyInstruction extends @microcode_key_instruction {
  MicrocodeKeyInstruction() { microcode_key_instructions(this, _, _, _, _, _, _, _) }
  Assembly::Function getFunction() {
    microcode_key_instructions(this, result, _, _, _, _, _, _)
  }
  int getBlockSerial() { microcode_key_instructions(this, _, result, _, _, _, _, _) }
  int getInstructionIndex() {
    microcode_key_instructions(this, _, _, result, _, _, _, _)
  }
  Files::Address getInstructionAddress() {
    microcode_key_instructions(this, _, _, _, result, _, _, _)
  }
  string getAddress() { result = this.getInstructionAddress().getValue() }
  string getOpcode() { microcode_key_instructions(this, _, _, _, _, result, _, _) }
  string getText() { microcode_key_instructions(this, _, _, _, _, _, result, _) }
  string getKind() { microcode_key_instructions(this, _, _, _, _, _, _, result) }
  predicate isCall() { this.getKind() = "call" }
  predicate isJump() { this.getKind() = "jump" }
  Files::Address getTargetAddress() {
    microcode_key_instruction_targets(this, result)
  }
  Assembly::Function getCallee() {
    this.isCall() and
    result.getFile() = this.getFunction().getFile() and
    result.getStartAddress() = this.getTargetAddress()
  }
  string toString() { result = this.getText() }
}

class MicrocodeBlock extends @microcode_block {
  MicrocodeBlock() { microcode_blocks(this, _, _, _, _, _, _) }
  Assembly::Function getFunction() { microcode_blocks(this, result, _, _, _, _, _) }
  int getSerial() { microcode_blocks(this, _, result, _, _, _, _) }
  Files::Address getStartAddress() { microcode_blocks(this, _, _, result, _, _, _) }
  Files::Address getEndAddress() { microcode_blocks(this, _, _, _, result, _, _) }
  string getBlockType() { microcode_blocks(this, _, _, _, _, result, _) }
  string getMaturity() { microcode_blocks(this, _, _, _, _, _, result) }
  MicrocodeBlock getASuccessor() { microcode_block_successors(_, this, result) }
  MicrocodeBlock getAPredecessor() { microcode_block_successors(_, result, this) }
  string toString() { result = this.getSerial().toString() }
}

class MicrocodeBlockSuccessor extends @microcode_block_successor {
  MicrocodeBlockSuccessor() { microcode_block_successors(this, _, _) }
  MicrocodeBlock getPredecessor() { microcode_block_successors(this, result, _) }
  MicrocodeBlock getSuccessor() { microcode_block_successors(this, _, result) }
  string toString() { result = this.getPredecessor().toString() }
}

class MicrocodeInstruction extends @microcode_instruction {
  MicrocodeInstruction() { microcode_instructions(this, _, _, _, _, _) }
  MicrocodeBlock getBlock() { microcode_instructions(this, result, _, _, _, _) }
  Assembly::Function getFunction() { result = this.getBlock().getFunction() }
  Files::File getFile() { result = this.getFunction().getFile() }
  int getIndex() { microcode_instructions(this, _, result, _, _, _) }
  Files::Address getInstructionAddress() { microcode_instructions(this, _, _, result, _, _) }
  string getAddress() { result = this.getInstructionAddress().getValue() }
  string getOpcode() { microcode_instructions(this, _, _, _, result, _) }
  string getMnemonic() { result = this.getOpcode() }
  string getText() { microcode_instructions(this, _, _, _, _, result) }
  predicate isCall() { microcode_call_instructions(this) }
  predicate isJump() { microcode_jump_instructions(this) }
  MicrocodeOperand getOperand(string role) {
    result.getInstruction() = this and result.getRole() = role
  }
  string getMAddress() {
    result = this.getBlock().getSerial().toString() + "." + this.getIndex().toString()
  }
  string toString() { result = this.getText() }
}

class MicrocodeOperand extends @microcode_operand {
  MicrocodeOperand() { microcode_operands(this, _, _, _, _, _, _) }
  MicrocodeInstruction getInstruction() { microcode_operands(this, result, _, _, _, _, _) }
  Assembly::Function getFunction() { result = this.getInstruction().getFunction() }
  int getIndex() { microcode_operands(this, _, result, _, _, _, _) }
  string getRole() { microcode_operands(this, _, _, result, _, _, _) }
  string getType() { microcode_operands(this, _, _, _, result, _, _) }
  int getSize() { microcode_operands(this, _, _, _, _, result, _) }
  string getOperand() { microcode_operands(this, _, _, _, _, _, result) }
  MicrocodeOperand getChild(int index) { microcode_operand_children(this, result, index, _) }
  string getChildRole() { microcode_operand_children(_, this, _, result) }
  MicrocodeInstruction getSubInstruction() {
    microcode_operand_sub_instructions(this, result)
  }
  predicate isDefinition() {
    this.getRole() = "dest"
    or
    exists(MicrocodeOperand parent, int index |
      parent.getChild(index) = this and parent.isDefinition()
    )
  }
  predicate isUse() {
    this.getRole() = ["left", "right", "argument"]
    or
    exists(MicrocodeOperand parent, int index |
      parent.getChild(index) = this and parent.isUse()
    )
  }
  string toString() { result = this.getOperand() }
}

class MicrocodeDefUseEdge extends @microcode_def_use_edge {
  MicrocodeDefUseEdge() { microcode_def_use_edges(this, _, _, _, _, _, _, _) }
  Assembly::Function getFunction() {
    microcode_def_use_edges(this, result, _, _, _, _, _, _)
  }
  int getIndex() { microcode_def_use_edges(this, _, result, _, _, _, _, _) }
  MicrocodeOperand getDefinition() {
    microcode_def_use_edges(this, _, _, result, _, _, _, _)
  }
  MicrocodeOperand getUse() {
    microcode_def_use_edges(this, _, _, _, result, _, _, _)
  }
  string getStorageKind() {
    microcode_def_use_edges(this, _, _, _, _, result, _, _)
  }
  string getStorageKey() {
    microcode_def_use_edges(this, _, _, _, _, _, result, _)
  }
  string getProvenance() {
    microcode_def_use_edges(this, _, _, _, _, _, _, result)
  }
  string toString() { result = this.getIndex().toString() }
}

class MicrocodeRegisterOperand extends MicrocodeOperand {
  MicrocodeRegisterOperand() { microcode_operand_registers(this, _, _) }
  int getRegisterNumber() { microcode_operand_registers(this, result, _) }
  string getRegisterName() { microcode_operand_registers(this, _, result) }
}

class MicrocodeNumberOperand extends MicrocodeOperand {
  MicrocodeNumberOperand() { microcode_operand_numbers(this, _, _) }
  string getSignedValue() { microcode_operand_numbers(this, result, _) }
  string getUnsignedValue() { microcode_operand_numbers(this, _, result) }
}

class MicrocodeAddressOperand extends MicrocodeOperand {
  MicrocodeAddressOperand() { microcode_operand_addresses(this, _) }
  Files::Address getTargetAddress() { microcode_operand_addresses(this, result) }
}

class MicrocodeStackOperand extends MicrocodeOperand {
  MicrocodeStackOperand() { microcode_operand_stack_variables(this, _) }
  int getStackOffset() { microcode_operand_stack_variables(this, result) }
  int getFrameIndex() { microcode_operand_stack_frames(this, result) }
}

class MicrocodeBlockOperand extends MicrocodeOperand {
  MicrocodeBlockOperand() { microcode_operand_block_refs(this, _) }
  MicrocodeBlock getTargetBlock() { microcode_operand_block_refs(this, result) }
}

class MicrocodeHelperOperand extends MicrocodeOperand {
  MicrocodeHelperOperand() { microcode_operand_helpers(this, _) }
  string getHelperName() { microcode_operand_helpers(this, result) }
}

class MicrocodeStringOperand extends MicrocodeOperand {
  MicrocodeStringOperand() { microcode_operand_strings(this, _) }
  string getValue() { microcode_operand_strings(this, result) }
}

class MicrocodeCallInfoOperand extends MicrocodeOperand {
  MicrocodeCallInfoOperand() {
    microcode_operand_call_info(this, _, _, _, _, _, _, _, _, _)
  }
  Files::Address getCalleeAddress() {
    microcode_operand_call_addresses(this, result)
  }
  int getFixedArgumentCount() {
    microcode_operand_call_info(this, result, _, _, _, _, _, _, _, _)
  }
  int getCallingConvention() {
    microcode_operand_call_info(this, _, result, _, _, _, _, _, _, _)
  }
  int getFlags() {
    microcode_operand_call_info(this, _, _, result, _, _, _, _, _, _)
  }
  string getFunctionRole() {
    microcode_operand_call_info(this, _, _, _, result, _, _, _, _, _)
  }
  int getArgumentCount() {
    microcode_operand_call_info(this, _, _, _, _, result, _, _, _, _)
  }
  predicate isVararg() {
    microcode_operand_call_info(this, _, _, _, _, _, 1, _, _, _)
  }
  predicate isNoReturn() {
    microcode_operand_call_info(this, _, _, _, _, _, _, 1, _, _)
  }
  predicate isPure() {
    microcode_operand_call_info(this, _, _, _, _, _, _, _, 1, _)
  }
  int getStackPointerDelta() {
    microcode_operand_call_info(this, _, _, _, _, _, _, _, _, result)
  }
  MicrocodeCallArgument getArgument(int index) {
    microcode_call_arguments(this, result, index, _, _, _)
  }
}

class MicrocodeCallArgument extends MicrocodeOperand {
  MicrocodeCallArgument() { microcode_call_arguments(_, this, _, _, _, _) }
  MicrocodeCallInfoOperand getCallInfo() {
    microcode_call_arguments(result, this, _, _, _, _)
  }
  int getArgumentIndex() { microcode_call_arguments(_, this, result, _, _, _) }
  string getName() { microcode_call_arguments(_, this, _, result, _, _) }
  string getTypeName() { microcode_call_arguments(_, this, _, _, result, _) }
  int getFlags() { microcode_call_arguments(_, this, _, _, _, result) }
  Files::Address getSourceAddress() {
    microcode_call_argument_addresses(this, result)
  }
}

predicate topLevelInstruction(MicrocodeInstruction instruction) {
  not exists(MicrocodeOperand operand | operand.getSubInstruction() = instruction)
}
