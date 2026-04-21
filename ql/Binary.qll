/** Provides classes for working with binary files. */

module Binary {
  class Function extends @function {
    Function() { functions(this, _, _, _, _, _) }
    File getFile() { functions(this, result, _, _, _, _) }
    string getName() { functions(this, _, result, _, _, _) }
    string getAddressStart() { functions(this, _, _, result, _, _) }
    string getAddressEnd() { functions(this, _, _, _, result, _) }
    int getFuncSize() { functions(this, _, _, _, _, result) }
    string toString() { result = this.getName() }
    DecompiledCode getDecompiledCode() { result.getFunction() = this }
    string getDecompiledCodeString() { result = this.getDecompiledCode().getCode() }
  }

  class Segment extends @segment {
    Segment() { segments(this, _, _, _, _, _) }
    File getFile() { segments(this, result, _, _, _, _) }
    string getName() { segments(this, _, result, _, _, _) }
    string getAddressStart() { segments(this, _, _, result, _, _) }
    string getAddressEnd() { segments(this, _, _, _, result, _) }
    int getPermissions() { segments(this, _, _, _, _, result) }
    string toString() { result = this.getName() }
  }

  class Instruction extends @instruction {
    Instruction() { instructions(this, _, _, _, _, _, _) }
    File getFile() { instructions(this, result, _, _, _, _, _) }
    string getAddress() { instructions(this, _, _, result, _, _, _) }
    string getMnemonic() { instructions(this, _, _, _, result, _, _) }
    Function getFunction() { instructions(this, _, result, _, _, _, _) }
    int breaksFlow() { instructions(this, _, _, _, _, result, _) }
    int isIndirect() { instructions(this, _, _, _, _, _, result) }
    string toString() { result = this.getMnemonic() }
  }

  class BasicBlock extends @basic_block {
    BasicBlock() { basic_blocks(this, _, _, _, _) }
    File getFile() { basic_blocks(this, result, _, _, _) }
    string getAddressStart() { basic_blocks(this, _, _, result, _) }
    string getAddressEnd() { basic_blocks(this, _, _, _, result) }
    Function getFunction() { basic_blocks(this, _, result, _, _) }
    string toString() { result = "BasicBlock in " + this.getFunction().getName() + " at " + this.getAddressStart() }
    Segment getSegment() {
      exists(Segment s | s.getAddressStart() <= this.getAddressStart() and this.getAddressStart() < s.getAddressEnd() and result = s)
    }
  }

  class Successor extends @successor {
    Successor() { successors(this, _, _) }
    BasicBlock getPredecessor() { successors(this, result, _) }
    BasicBlock getSuccessor() { successors(this, _, result) }
    string toString() { result = "Successor from " + this.getPredecessor().toString() + " to " + this.getSuccessor().toString() }
  }

  class Call extends @call {
    Call() { calls(this, _, _, _) }
    Function getCaller() { calls(this, result, _, _) }
    Function getCallee() { calls(this, _, result, _) }
    Instruction getInstruction() { calls(this, _, _, result) }
    string toString() { result = "Call from " + this.getCaller().getName() + " to " + this.getCallee().getName() }
  }

  class Operand extends @operand {
    Operand() { operands(this, _, _, _, _, _, _, _, _, _, _) }
    Instruction getInstruction() { operands(this, result, _, _, _, _, _, _, _, _, _) }
    int getIndex() { operands(this, _, result, _, _, _, _, _, _, _, _) }
    string getValue() { operands(this, _, _, result, _, _, _, _, _, _, _) }
    string getAddressOp() { operands(this, _, _, _, result, _, _, _, _, _, _) }
    string getDisplacement() { operands(this, _, _, _, _, result, _, _, _, _, _) }
    string getFormatted() { operands(this, _, _, _, _, _, result, _, _, _, _) }
    string getAccessType() { operands(this, _, _, _, _, _, _, result, _, _, _) }
    string getDataType() { operands(this, _, _, _, _, _, _, _, result, _, _) }
    int isFloatingPoint() { operands(this, _, _, _, _, _, _, _, _, result, _) }
    Function getTargetFunction() { operands(this, _, _, _, _, _, _, _, _, _, result) }
    string toString() { result = this.getFormatted() }
  }

  class String extends @string {
    String() { strings(this, _, _, _, _) }
    File getFile() { strings(this, result, _, _, _) }
    string getValue() { strings(this, _, result, _, _) }
    string getAddress() { strings(this, _, _, result, _) }
    int getLength() { strings(this, _, _, _, result) }
    string toString() { result = this.getValue() }
  }

  class Name extends @name {
    Name() { names(this, _, _, _) }
    File getFile() { names(this, result, _, _) }
    string getValue() { names(this, _, result, _) }
    string getAddress() { names(this, _, _, result) }
    string toString() { result = this.getValue() }
  }

  class File extends @file {
    File() { files(this, _) }
    string getName() { files(this, result) }
    string toString() { result = this.getName() }
  }

  class DatabaseMetadata extends @database_metadata {
    DatabaseMetadata() { database_metadata(this, _, _, _, _, _, _, _, _, _) }
    File getFile() { database_metadata(this, result, _, _, _, _, _, _, _, _) }
    string getArchitecture() { database_metadata(this, _, result, _, _, _, _, _, _, _) }
    int getBitness() { database_metadata(this, _, _, result, _, _, _, _, _, _) }
    string getFormat() { database_metadata(this, _, _, _, result, _, _, _, _, _) }
    string getMd5() { database_metadata(this, _, _, _, _, result, _, _, _, _) }
    string getSha256() { database_metadata(this, _, _, _, _, _, result, _, _, _) }
    string getCrc32() { database_metadata(this, _, _, _, _, _, _, result, _, _) }
    int getFileSize() { database_metadata(this, _, _, _, _, _, _, _, result, _) }
    string getAddressBase() { database_metadata(this, _, _, _, _, _, _, _, _, result) }
    string toString() { result = "Metadata for " + this.getFile().toString() }
  }

  class MicrocodeInstruction extends @microcode_instruction {
    MicrocodeInstruction() { microcode_instructions(this, _, _, _, _, _, _) }
    File getFile() { microcode_instructions(this, result, _, _, _, _, _) }
    Function getFunction() { microcode_instructions(this, _, result, _, _, _, _) }
    string getMAddress() { microcode_instructions(this, _, _, result, _, _, _) }
    string getAddress() { microcode_instructions(this, _, _, _, result, _, _) }
    string getMnemonic() { microcode_instructions(this, _, _, _, _, result, _) }
    string getComment() { microcode_instructions(this, _, _, _, _, _, result) }
    string toString() { result = this.getMnemonic() }
  }

  class MicrocodeOperand extends @microcode_operand {
    MicrocodeOperand() { microcode_operands(this, _, _, _) }
    MicrocodeInstruction getInstruction() { microcode_operands(this, result, _, _) }
    int getIndex() { microcode_operands(this, _, result, _) }
    string getOperand() { microcode_operands(this, _, _, result) }
    string toString() { result = this.getOperand() }
  }

  class DecompiledCode extends @decompiled_code {
    DecompiledCode() { decompiled_code(this, _, _, _) }
    File getFile() { decompiled_code(this, result, _, _) }
    Function getFunction() { decompiled_code(this, _, result, _) }
    string getCode() { decompiled_code(this, _, _, result) }
    string toString() { result = "Decompiled code for " + this.getFunction().getName() }
  }
}