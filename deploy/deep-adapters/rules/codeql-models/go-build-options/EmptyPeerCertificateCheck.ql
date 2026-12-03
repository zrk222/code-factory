/**
 * @name Certificate check accepts an empty peer certificate list
 * @description A certificate identity check returns success when no peer certificate is available.
 * @kind problem
 * @problem.severity warning
 * @precision medium
 * @id go/factory-empty-peer-certificate-check
 * @tags security
 *       external/cwe/cwe-295
 */
import go

predicate onlyReturnsSuccess(BlockStmt branch) {
  branch.getNumStmt() = 1 and
  exprRefersToNil(branch.getStmt(0).(ReturnStmt).getExpr())
}

predicate emptyCertificateParameter(Expr condition, Parameter certificates) {
  exists(EqlExpr compare, CallExpr length |
    condition = compare and length = Builtin::len().getACall().asExpr() and
    (length = compare.getLeftOperand() and compare.getRightOperand().getExactValue() = "0"
      or
     length = compare.getRightOperand() and compare.getLeftOperand().getExactValue() = "0") and
    length.getArgument(0).(Ident).uses(certificates) and
    certificates.getType().getUnderlyingType().(SliceType).getElementType().(PointerType)
      .getBaseType().hasQualifiedName("crypto/x509", "Certificate")
  )
}

predicate checksCertificateIdentity(RangeStmt loop, Parameter certificates) {
  exists(Variable peer, SelectorExpr subject, SelectorExpr name, IfStmt check |
    loop.getDomain().(Ident).uses(certificates) and
    loop.getValue().(Ident).refersTo(peer) and
    subject.getBase().(Ident).uses(peer) and subject.getSelector().getName() = "Subject" and
    name.getBase() = subject and name.getSelector().getName() = "CommonName" and
    name.getParent+() = check.getCond() and
    check.getParent+() = loop.getBody() and onlyReturnsSuccess(check.getThen())
  )
}

from IfStmt missing, Parameter certificates, FuncDecl check, RangeStmt verification, int index,
  CallExpr rejection
where
  missing = check.getBody().getStmt(index) and
  check.getType().getNumResult() = 1 and check.getType().getResultType(0) = Builtin::error().getType() and
  not exists(missing.getInit()) and
  emptyCertificateParameter(missing.getCond(), certificates) and onlyReturnsSuccess(missing.getThen()) and
  checksCertificateIdentity(verification, certificates) and
  verification.getEnclosingFunction() = check and
  verification.getLocation().getEndLine() < missing.getLocation().getStartLine() and
  rejection = check.getBody().getStmt(index + 1).(ReturnStmt).getExpr() and
  (rejection.getTarget().hasQualifiedName("errors", "New") or
   rejection.getTarget().hasQualifiedName("fmt", "Errorf"))
select missing.getCond(),
  "This certificate identity check permits an empty certificate list. Verify how these requests are authenticated."
