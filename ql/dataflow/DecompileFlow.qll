/**
 * Intraprocedural variable and expression flow derived from typed pseudocode
 * and its CFG.
 *
 * Nothing here crosses a call. `flowsTo` relates two expressions in one function
 * body and says nothing about a value that leaves through an argument or arrives
 * through a return.
 */

private import internal.Pseudocode as Pseudocode
private import controlflow.ControlFlow as ControlFlowImpl

module DecompileFlow {
  private Pseudocode::PseudocodeInstruction enclosingInstruction(
    Pseudocode::PseudocodeNode node
  ) {
    result = node.getParent()
    or
    not exists(Pseudocode::PseudocodeInstruction instruction |
      instruction = node.getParent()
    ) and
    result = enclosingInstruction(node.getParent())
  }

  predicate defines(
    Pseudocode::PseudocodeInstruction instruction,
    Pseudocode::LocalVariable variable,
    Pseudocode::VariableExpression definition
  ) {
    definition.getVariable() = variable and
    enclosingInstruction(definition.getNode()) = instruction and
    (
      exists(Pseudocode::AssignmentExpression assignment |
        assignment.getTarget() = definition
      )
      or
      exists(Pseudocode::UpdateExpression update |
        update.getOperand() = definition
      )
    )
  }

  predicate uses(
    Pseudocode::PseudocodeInstruction instruction,
    Pseudocode::LocalVariable variable,
    Pseudocode::VariableExpression use
  ) {
    use.getVariable() = variable and
    enclosingInstruction(use.getNode()) = instruction and
    not exists(Pseudocode::SimpleAssignmentExpression assignment |
      assignment.getTarget() = use
    )
  }

  private predicate hasDefinition(
    Pseudocode::PseudocodeInstruction instruction,
    Pseudocode::LocalVariable variable
  ) {
    exists(Pseudocode::VariableExpression definition |
      defines(instruction, variable, definition)
    )
  }

  private predicate reachesWithoutRedefinition(
    Pseudocode::PseudocodeInstruction origin,
    Pseudocode::PseudocodeInstruction current,
    Pseudocode::LocalVariable variable
  ) {
    ControlFlowImpl::ControlFlow::pseudocodeEdge(origin, current) and
    not hasDefinition(current, variable)
    or
    exists(Pseudocode::PseudocodeInstruction previous |
      reachesWithoutRedefinition(origin, previous, variable) and
      ControlFlowImpl::ControlFlow::pseudocodeEdge(previous, current) and
      not hasDefinition(current, variable)
    )
  }

  predicate definitionReachesUse(
    Pseudocode::VariableExpression definition,
    Pseudocode::VariableExpression use
  ) {
    exists(
      Pseudocode::LocalVariable variable,
      Pseudocode::PseudocodeInstruction definitionInstruction,
      Pseudocode::PseudocodeInstruction useInstruction,
      Pseudocode::PseudocodeInstruction predecessor
    |
      defines(definitionInstruction, variable, definition) and
      uses(useInstruction, variable, use) and
      definitionInstruction != useInstruction and
      ControlFlowImpl::ControlFlow::pseudocodeEdge(
        predecessor, useInstruction
      ) and
      (
        predecessor = definitionInstruction
        or
        reachesWithoutRedefinition(
          definitionInstruction, predecessor, variable
        )
      )
    )
  }

  predicate argumentReachesUse(
    Pseudocode::LocalVariable argument,
    Pseudocode::VariableExpression use
  ) {
    argument.isArgument() and
    exists(
      Pseudocode::PseudocodeInstruction entry,
      Pseudocode::PseudocodeInstruction useInstruction,
      Pseudocode::PseudocodeInstruction predecessor
    |
      entry.isEntry() and
      entry.getFunction() = argument.getFunction() and
      uses(useInstruction, argument, use) and
      ControlFlowImpl::ControlFlow::pseudocodeEdge(
        predecessor, useInstruction
      ) and
      (
        predecessor = entry
        or
        reachesWithoutRedefinition(entry, predecessor, argument)
      )
    )
  }

  /**
   * Holds if `sink` reads a value `source` produced in the same function.
   *
   * Every step stays inside one function body. A value passed to a call and a
   * value returned from one are not steps: relating them needs the callee's
   * parameter to be identified by signature position and the return to be tied
   * to the invocation that consumed it, and neither is modelled here.
   */
  predicate valueFlowStep(
    Pseudocode::PseudocodeExpression source,
    Pseudocode::PseudocodeExpression sink
  ) {
    sink = source.getNode().getParent() and
    source.getNode().getChildRole() != "target" and
    source.getNode().getChildRole() != "callee" and
    source.getNode().getChildRole() != "argument"
    or
    definitionReachesUse(source, sink)
  }

  predicate flowsTo(
    Pseudocode::PseudocodeExpression source,
    Pseudocode::PseudocodeExpression sink
  ) {
    valueFlowStep(source, sink)
    or
    exists(Pseudocode::PseudocodeExpression intermediate |
      flowsTo(source, intermediate) and
      valueFlowStep(intermediate, sink)
    )
  }
}
