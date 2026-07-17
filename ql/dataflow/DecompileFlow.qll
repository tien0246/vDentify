/** Variable and expression flow derived from typed pseudocode and its CFG. */

private import internal.Assembly as Assembly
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

  private predicate expressionStep(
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

  private predicate argumentStep(
    Pseudocode::PseudocodeExpression source,
    Pseudocode::VariableExpression sink
  ) {
    exists(
      Pseudocode::CallExpression call,
      Assembly::Function callee,
      Pseudocode::LocalVariable parameter,
      int index
    |
      source = call.getArgument(index) and
      callee = call.getCallee() and
      parameter = Pseudocode::TypeModel::getArgument(callee, index) and
      argumentReachesUse(parameter, sink)
    )
  }

  private predicate returnStep(
    Pseudocode::PseudocodeExpression source,
    Pseudocode::CallExpression sink
  ) {
    exists(Pseudocode::ReturnInstruction returnInstruction |
      source = returnInstruction.getValue() and
      sink.getCallee() = returnInstruction.getFunction()
    )
  }

  predicate valueFlowStep(
    Pseudocode::PseudocodeExpression source,
    Pseudocode::PseudocodeExpression sink
  ) {
    expressionStep(source, sink)
    or
    argumentStep(source, sink)
    or
    returnStep(source, sink)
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
