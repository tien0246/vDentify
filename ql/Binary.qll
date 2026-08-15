/** Stable public facade for the binary CodeQL standard library. */

private import internal.Files as Files
private import internal.Assembly as Assembly
private import internal.Pseudocode as Pseudocode
private import internal.Microcode as Microcode
private import controlflow.ControlFlow as ControlFlowImpl
private import dataflow.LocalFlow as LocalFlowImpl
private import dataflow.DecompileFlow as DecompileFlowImpl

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
  class Successor = Assembly::Successor;
  class Call = Assembly::Call;
  class String = Assembly::String;
  class Name = Assembly::Name;
  class ImportSymbol = Assembly::ImportSymbol;
  class DecompiledCode = Assembly::DecompiledCode;
  class FunctionAnalysisStatus = Assembly::FunctionAnalysisStatus;
  class FlirtSignatureApplication = Assembly::FlirtSignatureApplication;
  class FlirtFunctionMatch = Assembly::FlirtFunctionMatch;

  class Type = Pseudocode::Type;
  class VoidType = Pseudocode::VoidType;
  class PointerType = Pseudocode::PointerType;
  class ArrayType = Pseudocode::ArrayType;
  class FunctionType = Pseudocode::FunctionType;
  class StructType = Pseudocode::StructType;
  class UnionType = Pseudocode::UnionType;
  class EnumType = Pseudocode::EnumType;
  class BooleanType = Pseudocode::BooleanType;
  class BitfieldType = Pseudocode::BitfieldType;
  class FloatingType = Pseudocode::FloatingType;
  class IntegerType = Pseudocode::IntegerType;
  class OtherType = Pseudocode::OtherType;
  class FunctionTypeParameter = Pseudocode::FunctionTypeParameter;
  class TypeMember = Pseudocode::TypeMember;
  class EnumMember = Pseudocode::EnumMember;
  class LocalVariable = Pseudocode::LocalVariable;
  class PseudocodeNode = Pseudocode::PseudocodeNode;
  class PseudocodeInstruction = Pseudocode::PseudocodeInstruction;
  class PseudocodeExpression = Pseudocode::PseudocodeExpression;
  class PseudocodeCfgEdge = Pseudocode::PseudocodeCfgEdge;
  class AssignmentExpression = Pseudocode::AssignmentExpression;
  class SimpleAssignmentExpression = Pseudocode::SimpleAssignmentExpression;
  class CompoundAssignmentExpression = Pseudocode::CompoundAssignmentExpression;
  class BinaryExpression = Pseudocode::BinaryExpression;
  class UnaryExpression = Pseudocode::UnaryExpression;
  class TernaryExpression = Pseudocode::TernaryExpression;
  class UpdateExpression = Pseudocode::UpdateExpression;
  class CallExpression = Pseudocode::CallExpression;
  class VariableExpression = Pseudocode::VariableExpression;
  class NumberExpression = Pseudocode::NumberExpression;
  class StringExpression = Pseudocode::StringExpression;
  class ObjectExpression = Pseudocode::ObjectExpression;
  class HelperExpression = Pseudocode::HelperExpression;
  class MemberAccessExpression = Pseudocode::MemberAccessExpression;
  class PointerAccessExpression = Pseudocode::PointerAccessExpression;
  class CastExpression = Pseudocode::CastExpression;
  class IndexExpression = Pseudocode::IndexExpression;
  class IfInstruction = Pseudocode::IfInstruction;
  class LoopInstruction = Pseudocode::LoopInstruction;
  class ReturnInstruction = Pseudocode::ReturnInstruction;
  class GotoInstruction = Pseudocode::GotoInstruction;
  module TypeModel = Pseudocode::TypeModel;

  class MicrocodeBlock = Microcode::MicrocodeBlock;
  class MicrocodeBlockSuccessor = Microcode::MicrocodeBlockSuccessor;
  class FunctionMicrocodeSummary = Microcode::FunctionMicrocodeSummary;
  class MicrocodeKeyInstruction = Microcode::MicrocodeKeyInstruction;
  class MicrocodeInstruction = Microcode::MicrocodeInstruction;
  class MicrocodeOperand = Microcode::MicrocodeOperand;
  class MicrocodeDefUseEdge = Microcode::MicrocodeDefUseEdge;
  class MicrocodeRegisterOperand = Microcode::MicrocodeRegisterOperand;
  class MicrocodeNumberOperand = Microcode::MicrocodeNumberOperand;
  class MicrocodeAddressOperand = Microcode::MicrocodeAddressOperand;
  class MicrocodeStackOperand = Microcode::MicrocodeStackOperand;
  class MicrocodeBlockOperand = Microcode::MicrocodeBlockOperand;
  class MicrocodeHelperOperand = Microcode::MicrocodeHelperOperand;
  class MicrocodeStringOperand = Microcode::MicrocodeStringOperand;
  class MicrocodeCallInfoOperand = Microcode::MicrocodeCallInfoOperand;
  class MicrocodeCallArgument = Microcode::MicrocodeCallArgument;

  predicate topLevelMicrocodeInstruction(MicrocodeInstruction instruction) {
    Microcode::topLevelInstruction(instruction)
  }

  module ControlFlow = ControlFlowImpl::ControlFlow;
  module LocalFlow = LocalFlowImpl::LocalFlow;
  module DecompileFlow = DecompileFlowImpl::DecompileFlow;
}
