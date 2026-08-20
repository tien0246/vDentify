/** Stable public facade for the binary CodeQL standard library. */

private import internal.Files as Files
private import internal.Assembly as Assembly
private import internal.Pseudocode as Pseudocode
private import internal.Microcode as Microcode
private import controlflow.ControlFlow as ControlFlowImpl
private import dataflow.LocalFlow as LocalFlowImpl

module Binary {
  class File = Files::File;
  class BinaryInput = Files::BinaryInput;
  class Address = Files::Address;
  class DatabaseMetadata = Files::DatabaseMetadata;
  class Segment = Files::Segment;

  class Function = Assembly::Function;
  class FunctionChunk = Assembly::FunctionChunk;
  class Instruction = Assembly::Instruction;
  class Operand = Assembly::Operand;
  class BasicBlock = Assembly::BasicBlock;
  class Call = Assembly::Call;
  class String = Assembly::String;
  class Name = Assembly::Name;
  class DecompiledCode = Assembly::DecompiledCode;
  class FunctionAnalysisStatus = Assembly::FunctionAnalysisStatus;
  class FlirtSignatureApplication = Assembly::FlirtSignatureApplication;
  class FlirtFunctionMatch = Assembly::FlirtFunctionMatch;

  class Type = Pseudocode::Type;
  class FunctionType = Pseudocode::FunctionType;
  class EnumType = Pseudocode::EnumType;
  class FunctionTypeParameter = Pseudocode::FunctionTypeParameter;
  class EnumMember = Pseudocode::EnumMember;
  class LocalVariable = Pseudocode::LocalVariable;
  class PseudocodeNode = Pseudocode::PseudocodeNode;
  class PseudocodeExpression = Pseudocode::PseudocodeExpression;
  class CallExpression = Pseudocode::CallExpression;
  class ObjectExpression = Pseudocode::ObjectExpression;
  module TypeModel = Pseudocode::TypeModel;

  class MicrocodeBlock = Microcode::MicrocodeBlock;
  class FunctionMicrocodeSummary = Microcode::FunctionMicrocodeSummary;
  class MicrocodeKeyInstruction = Microcode::MicrocodeKeyInstruction;
  class MicrocodeInstruction = Microcode::MicrocodeInstruction;
  class MicrocodeOperand = Microcode::MicrocodeOperand;
  class MicrocodeDefUseEdge = Microcode::MicrocodeDefUseEdge;
  class MicrocodeAddressOperand = Microcode::MicrocodeAddressOperand;
  class MicrocodeCallInfoOperand = Microcode::MicrocodeCallInfoOperand;
  class MicrocodeCallArgument = Microcode::MicrocodeCallArgument;

  predicate topLevelMicrocodeInstruction(MicrocodeInstruction instruction) {
    Microcode::topLevelInstruction(instruction)
  }

  module ControlFlow = ControlFlowImpl::ControlFlow;
  module LocalFlow = LocalFlowImpl::LocalFlow;
}
