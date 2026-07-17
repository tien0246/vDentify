/** Local def-use relations derived from normalized microcode operands. */

private import internal.Microcode as Microcode

module LocalFlow {
  predicate sameStorage(
    Microcode::MicrocodeOperand left, Microcode::MicrocodeOperand right
  ) {
    exists(Microcode::MicrocodeRegisterOperand l, Microcode::MicrocodeRegisterOperand r |
      l = left and r = right and l.getRegisterNumber() = r.getRegisterNumber()
    )
    or
    exists(Microcode::MicrocodeStackOperand l, Microcode::MicrocodeStackOperand r |
      l = left and r = right and l.getStackOffset() = r.getStackOffset()
    )
    or
    exists(Microcode::MicrocodeAddressOperand l, Microcode::MicrocodeAddressOperand r |
      l = left and r = right and l.getTargetAddress() = r.getTargetAddress()
    )
  }

  predicate definitionReachesUse(
    Microcode::MicrocodeOperand definition, Microcode::MicrocodeOperand use
  ) {
    definition.isDefinition() and
    use.isUse() and
    Microcode::topLevelInstruction(definition.getInstruction()) and
    Microcode::topLevelInstruction(use.getInstruction()) and
    sameStorage(definition, use) and
    definition.getInstruction().getBlock() = use.getInstruction().getBlock() and
    definition.getInstruction().getIndex() < use.getInstruction().getIndex() and
    not exists(Microcode::MicrocodeOperand overwrite |
      overwrite.isDefinition() and
      sameStorage(definition, overwrite) and
      overwrite.getInstruction().getBlock() = definition.getInstruction().getBlock() and
      definition.getInstruction().getIndex() < overwrite.getInstruction().getIndex() and
      overwrite.getInstruction().getIndex() < use.getInstruction().getIndex()
    )
  }
}
