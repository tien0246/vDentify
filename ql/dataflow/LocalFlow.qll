/** Local def-use relations materialized from normalized microcode operands. */

private import internal.Microcode as Microcode

module LocalFlow {
  predicate definitionReachesUse(
    Microcode::MicrocodeOperand definition, Microcode::MicrocodeOperand use
  ) {
    exists(Microcode::MicrocodeDefUseEdge edge |
      edge.getDefinition() = definition and edge.getUse() = use
    )
  }

  string definitionReachesUseProvenance(
    Microcode::MicrocodeOperand definition, Microcode::MicrocodeOperand use
  ) {
    exists(Microcode::MicrocodeDefUseEdge edge |
      edge.getDefinition() = definition and
      edge.getUse() = use and
      result = edge.getProvenance()
    )
  }
}
