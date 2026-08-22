/** Functions, assembly instructions, operands, CFG blocks, and calls. */

private import internal.Files as Files

class Function extends @function {
  Function() { functions(this, _, _, _, _, _, _, _) }
  Files::File getFile() { functions(this, result, _, _, _, _, _, _) }
  string getName() { functions(this, _, result, _, _, _, _, _) }
  Files::Address getStartAddress() { functions(this, _, _, result, _, _, _, _) }
  Files::Address getEndAddress() { functions(this, _, _, _, result, _, _, _) }
  string getAddressStart() { result = this.getStartAddress().getValue() }
  string getAddressEnd() { result = this.getEndAddress().getValue() }
  string getSignature() { functions(this, _, _, _, _, result, _, _) }
  int getFlags() { functions(this, _, _, _, _, _, result, _) }
  int getFuncSize() { functions(this, _, _, _, _, _, _, result) }
  DecompiledCode getDecompiledCode() { result.getFunction() = this }
  string getDecompiledCodeString() { result = this.getDecompiledCode().getCode() }
  BasicBlock getEntryBlock() { function_entry_blocks(this, result) }
  FlirtFunctionMatch getFlirtMatch() { result.getFunction() = this }
  predicate hasCustomFlirtName() { exists(this.getFlirtMatch()) }
  FunctionChunk getAChunk() { result.getFunction() = this }
  string toString() { result = this.getName() }
}

class FlirtSignatureApplication extends @flirt_signature_application {
  FlirtSignatureApplication() {
    flirt_signature_applications(this, _, _, _, _, _, _, _, _, _, _, _)
  }
  Files::BinaryInput getInput() {
    flirt_signature_applications(this, result, _, _, _, _, _, _, _, _, _, _)
  }
  string getRepositoryCommit() {
    flirt_signature_applications(this, _, result, _, _, _, _, _, _, _, _, _)
  }
  string getSignaturePath() {
    flirt_signature_applications(this, _, _, result, _, _, _, _, _, _, _, _)
  }
  string getSignatureSha256() {
    flirt_signature_applications(this, _, _, _, result, _, _, _, _, _, _, _)
  }
  string getLibraryFamily() {
    flirt_signature_applications(this, _, _, _, _, result, _, _, _, _, _, _)
  }
  string getArtifact() {
    flirt_signature_applications(this, _, _, _, _, _, result, _, _, _, _, _)
  }
  string getPackageVersion() {
    flirt_signature_applications(this, _, _, _, _, _, _, result, _, _, _, _)
  }
  int getProbeMatchCount() {
    flirt_signature_applications(this, _, _, _, _, _, _, _, result, _, _, _)
  }
  int getApplyMatchCount() {
    flirt_signature_applications(this, _, _, _, _, _, _, _, _, result, _, _)
  }
  string getSelectionReason() {
    flirt_signature_applications(this, _, _, _, _, _, _, _, _, _, result, _)
  }
  int getConfidence() {
    flirt_signature_applications(this, _, _, _, _, _, _, _, _, _, _, result)
  }
  string toString() { result = this.getSignaturePath() }
}

class FlirtFunctionMatch extends @flirt_function_match {
  FlirtFunctionMatch() { flirt_function_matches(this, _, _, _, _) }
  FlirtSignatureApplication getApplication() {
    flirt_function_matches(this, result, _, _, _)
  }
  Function getFunction() { flirt_function_matches(this, _, result, _, _) }
  string getName() { flirt_function_matches(this, _, _, result, _) }
  string getLibraryName() { flirt_function_matches(this, _, _, _, result) }
  string toString() { result = this.getName() }
}

class FunctionChunk extends @function_chunk {
  FunctionChunk() { function_chunks(this, _, _, _, _) }
  Function getFunction() { function_chunks(this, result, _, _, _) }
  Files::Address getStartAddress() { function_chunks(this, _, result, _, _) }
  Files::Address getEndAddress() { function_chunks(this, _, _, result, _) }
  predicate isMain() { function_chunks(this, _, _, _, 1) }
  string toString() { result = this.getStartAddress().getValue() }
}

class Instruction extends @instruction {
  Instruction() { instructions(this, _, _) }
  Function getFunction() { function_instructions(result, this) }
  Files::File getFile() { result = this.getInstructionAddress().getFile() }
  Files::Address getInstructionAddress() { instructions(this, result, _) }
  string getAddress() { result = this.getInstructionAddress().getValue() }
  string getMnemonic() { instructions(this, _, result) }
  predicate breaksFlow() { instruction_flow_breaks(this) }
  predicate isIndirect() { indirect_instructions(this) }
  BasicBlock getBasicBlock() { basic_block_instructions(result, this, _) }
  int getBlockIndex() { basic_block_instructions(_, this, result) }
  Instruction getNextInBlock() {
    this.getBasicBlock() = result.getBasicBlock() and
    result.getBlockIndex() = this.getBlockIndex() + 1
  }
  string toString() { result = this.getMnemonic() }
}

class Operand extends @operand {
  Operand() { operands(this, _, _, _, _, _, _, _) }
  Instruction getInstruction() { operands(this, result, _, _, _, _, _, _) }
  int getIndex() { operands(this, _, result, _, _, _, _, _) }
  string getValue() { operands(this, _, _, result, _, _, _, _) }
  string getDisplacement() { operands(this, _, _, _, result, _, _, _) }
  string getFormatted() { operands(this, _, _, _, _, result, _, _) }
  string getAccessType() { operands(this, _, _, _, _, _, result, _) }
  string getDataType() { operands(this, _, _, _, _, _, _, result) }
  predicate isFloatingPoint() { floating_point_operands(this) }
  Files::Address getOperandAddress() { operand_addresses(this, result) }
  string getAddressOp() { result = this.getOperandAddress().getValue() }
  Function getTargetFunction() { operand_target_functions(this, result) }

  /**
   * The function this operand refers to, when the operand address is that
   * function's entry.
   *
   * `getTargetFunction` reports the raw extracted relation, which resolves a
   * target address to whatever function contains it. A branch into the middle of
   * a function names an address inside that function, not a reference to it, so
   * every intra-function jump is recorded against its own enclosing function.
   * Requiring the entry address is what separates a call from a branch.
   *
   * Reading the raw relation erased the only thing a measured patch changed: one
   * case differed in exactly one byte of one binary, the displacement of a `jnz`
   * whose target moved past two `free` calls, and normalizing both sides to
   * `function:<enclosing>` made the two functions compare equal. The assembly diff
   * reported no hunks over 47 instructions and the instruction fingerprints
   * matched, so the analysis was told a changed function was identical.
   */
  Function getReferencedFunction() {
    result = this.getTargetFunction() and
    result.getAddressStart() = this.getAddressOp()
  }

  string toString() { result = this.getFormatted() }
}

class BasicBlock extends @basic_block {
  BasicBlock() { basic_blocks(this, _, _, _) }
  Function getFunction() { basic_blocks(this, result, _, _) }
  Files::File getFile() { result = this.getFunction().getFile() }
  Files::Address getStartAddress() { basic_blocks(this, _, result, _) }
  Files::Address getEndAddress() { basic_blocks(this, _, _, result) }
  string getAddressStart() { result = this.getStartAddress().getValue() }
  string getAddressEnd() { result = this.getEndAddress().getValue() }
  Files::Segment getSegment() { result.contains(this.getStartAddress()) }
  Instruction getInstruction(int index) { basic_block_instructions(this, result, index) }
  Instruction getAnInstruction() { basic_block_instructions(this, result, _) }
  BasicBlock getASuccessor() { basic_block_successors(_, this, result) }
  BasicBlock getAPredecessor() { basic_block_successors(_, result, this) }
  predicate isEntry() { this = this.getFunction().getEntryBlock() }
  string toString() { result = this.getAddressStart() }
}

class Call extends @call {
  Call() { calls(this, _, _) }
  Instruction getInstruction() { calls(this, result, _) }
  Function getCaller() { result = this.getInstruction().getFunction() }
  Function getCallee() { call_callees(this, result) }
  Files::Address getTargetAddress() { call_targets(this, result) }
  string getKind() { calls(this, _, result) }
  predicate isDirect() { this.getKind() = "direct" }
  predicate isIndirect() { this.getKind() = "indirect" }
  predicate isResolved() { exists(Function callee | callee = this.getCallee()) }
  string toString() { result = this.getInstruction().getAddress() }
}

class String extends @string {
  String() { strings(this, _, _, _, _) }
  Files::File getFile() { strings(this, result, _, _, _) }
  Files::Address getStringAddress() { strings(this, _, result, _, _) }
  string getAddress() { result = this.getStringAddress().getValue() }
  string getValue() { strings(this, _, _, result, _) }
  int getLength() { strings(this, _, _, _, result) }
  string toString() { result = this.getValue() }
}

class Name extends @name {
  Name() { names(this, _, _, _) }
  Files::File getFile() { names(this, result, _, _) }
  Files::Address getNameAddress() { names(this, _, result, _) }
  string getAddress() { result = this.getNameAddress().getValue() }
  string getValue() { names(this, _, _, result) }
  string toString() { result = this.getValue() }
}

class DecompiledCode extends @decompiled_code {
  DecompiledCode() { decompiled_code(this, _, _) }
  Function getFunction() { decompiled_code(this, result, _) }
  Files::File getFile() { result = this.getFunction().getFile() }
  string getCode() { decompiled_code(this, _, result) }
  string toString() { result = this.getFunction().getName() }
}

class FunctionAnalysisStatus extends @function_analysis_status {
  FunctionAnalysisStatus() { function_analysis_status(this, _, _, _, _, _) }
  Function getFunction() { function_analysis_status(this, result, _, _, _, _) }
  string getStage() { function_analysis_status(this, _, result, _, _, _) }
  string getStatus() { function_analysis_status(this, _, _, result, _, _) }
  string getErrorKind() { function_analysis_status(this, _, _, _, result, _) }
  string getMessage() { function_analysis_status(this, _, _, _, _, result) }
  predicate succeeded() { this.getStatus() = "success" }
  predicate failed() { this.getStatus() = "failure" }
  string toString() { result = this.getStage() + ":" + this.getStatus() }
}
