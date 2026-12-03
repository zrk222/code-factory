/**
 * @name Unchecked signed frame length
 * @description Adding a header length to a read-only byte buffer length can overflow the signed frame field.
 * @kind problem
 * @problem.severity warning
 * @precision medium
 * @id factory/cs/unchecked-binary-frame-length
 * @tags security
 *       external/cwe/cwe-190
 */
import csharp

private predicate byteBufferLength(PropertyAccess length, Parameter buffer) {
  exists(ConstructedType type |
    length.getTarget().getName() = "Length" and
    length.getQualifier().(ParameterAccess).getTarget() = buffer and
    type = buffer.getType() and
    type.getUnboundDeclaration().getNamespace().getFullName() = "System" and
    type.getUnboundDeclaration().getUndecoratedName() = ["ReadOnlySpan", "ReadOnlyMemory"] and
    type.getTypeArgument(0) instanceof ByteType
  )
}

private predicate overflowChecked(AddExpr addition) {
  exists(Element guard |
    guard = addition.getParent+() and
    (guard instanceof CheckedExpr or guard instanceof CheckedStmt) and
    not exists(Element inner |
      inner = addition.getParent+() and guard = inner.getParent+() and
      (inner instanceof UncheckedExpr or inner instanceof UncheckedStmt)
    )
  )
}

private predicate precedingLimit(MethodCall call, Parameter buffer, int overhead) {
  exists(BlockStmt block, IfStmt guard, ExprStmt statement, ComparisonOperation cmp,
    PropertyAccess limitLength, int index |
    block.getStmt(index) = guard and block.getStmt(index + 1) = statement and
    statement.getExpr() = call and
    cmp = guard.getCondition() and cmp.getOperator() = ">" and
    cmp.getLeftOperand() = limitLength and byteBufferLength(limitLength, buffer) and
    cmp.getRightOperand().getIntValue() = 2147483647 - overhead and
    (guard.getThen() instanceof ThrowStmt or
      exists(BlockStmt body | body = guard.getThen() and body.getNumberOfStmts() = 1 and body.getStmt(0) instanceof ThrowStmt)) and
    not exists(guard.getElse())
  )
}

from MethodCall write, AddExpr addition, PropertyAccess length, Parameter buffer, int overhead
where
  write.getTarget().getName() = "WriteInt32" and
  write.getNumberOfArguments() = 1 and
  write.getTarget().getParameter(0).getType() instanceof IntType and
  write.getArgument(0) = addition and
  addition.getLeftOperand() = length and byteBufferLength(length, buffer) and
  overhead = addition.getRightOperand().(IntegerLiteral).getIntValue() and overhead > 0 and
  not overflowChecked(addition) and not precedingLimit(write, buffer, overhead)
select addition, "Use checked arithmetic or prove the upper bound before writing this frame length."
