/** Derived assembly and microcode control-flow predicates. */

private import internal.Assembly as Assembly
private import internal.Microcode as Microcode
private import internal.Pseudocode as Pseudocode

module ControlFlow {
  predicate basicBlockEdge(Assembly::BasicBlock predecessor, Assembly::BasicBlock successor) {
    successor = predecessor.getASuccessor()
  }

  predicate basicBlockReaches(Assembly::BasicBlock source, Assembly::BasicBlock sink) {
    sink = source.getASuccessor*()
  }

  predicate instructionEdge(Assembly::Instruction predecessor, Assembly::Instruction successor) {
    successor = predecessor.getNextInBlock()
    or
    exists(Assembly::BasicBlock nextBlock |
      nextBlock = predecessor.getBasicBlock().getASuccessor() and
      not exists(predecessor.getNextInBlock()) and
      successor = nextBlock.getInstruction(0)
    )
  }

  predicate callGraphEdge(Assembly::Function caller, Assembly::Function callee) {
    exists(Assembly::Call call | call.getCaller() = caller and call.getCallee() = callee)
  }

  predicate pseudocodeEdge(
    Pseudocode::PseudocodeInstruction predecessor,
    Pseudocode::PseudocodeInstruction successor
  ) {
    successor = predecessor.getASuccessor()
  }

  predicate pseudocodeReaches(
    Pseudocode::PseudocodeInstruction source,
    Pseudocode::PseudocodeInstruction sink
  ) {
    sink = source.getASuccessor*()
  }

  predicate microcodeBlockReaches(
    Microcode::MicrocodeBlock source, Microcode::MicrocodeBlock sink
  ) {
    sink = source.getASuccessor*()
  }
}
