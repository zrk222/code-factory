/**
 * @name File-derived compiler option in a Make argument
 * @description A decoded file value is used to construct a compiler option for a build command.
 * @kind problem
 * @problem.severity warning
 * @precision medium
 * @id go/factory-file-derived-build-option
 * @tags security
 *       external/cwe/cwe-078
 */
import go

predicate makeArguments(SliceLit vector) {
  vector.getElement(0).(StringLit).getStringValue() = "make"
}

predicate commandOperandBases(CallExpr command, Expr nameBase, Expr argumentsBase) {
  exists(int offset, IndexExpr name, SliceExpr arguments |
    (
      command.getTarget().hasQualifiedName("os/exec", "Command") and offset = 0
      or
      command.getTarget().hasQualifiedName("os/exec", "CommandContext") and offset = 1
    ) and
    name = command.getArgument(offset) and arguments = command.getArgument(offset + 1) and
    name.getIndex().(IntLit).getText() = "0" and arguments.getLow().(IntLit).getText() = "1" and
    nameBase = name.getBase() and argumentsBase = arguments.getBase()
  )
}

module MakeCommandArguments implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { makeArguments(source.asExpr().(SliceLit)) }

  predicate isSink(DataFlow::Node sink) {
    exists(CallExpr command, Expr nameBase, Expr argumentsBase |
      commandOperandBases(command, nameBase, argumentsBase) and sink.asExpr() = [nameBase, argumentsBase]
    )
  }
}

module ExecutedArguments = DataFlow::Global<MakeCommandArguments>;

predicate reachesCommand(SliceLit vector) {
  exists(CallExpr command, Expr nameBase, Expr argumentsBase |
    commandOperandBases(command, nameBase, argumentsBase) and
    ExecutedArguments::flow(DataFlow::exprNode(vector), DataFlow::exprNode(nameBase)) and
    ExecutedArguments::flow(DataFlow::exprNode(vector), DataFlow::exprNode(argumentsBase))
  )
}

module FileToCompilerOption implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    exists(DataFlow::CallNode call |
      call.getTarget().hasQualifiedName("os", "ReadFile") and source = call.getResult(0)
    )
  }

  predicate isSink(DataFlow::Node sink) {
    exists(SliceLit args, AddExpr option |
      makeArguments(args) and reachesCommand(args) and
      option = args.getAnElement() and
      option.getLeftOperand().(StringLit).getStringValue() = "CFLAGS=" and
      sink.asExpr() = option
    )
  }
}

module Flow = TaintTracking::Global<FileToCompilerOption>;

from DataFlow::Node sink
where exists(DataFlow::Node source | Flow::flow(source, sink))
select sink.asExpr(), "Verify file-derived compiler options before including them in a build command."
