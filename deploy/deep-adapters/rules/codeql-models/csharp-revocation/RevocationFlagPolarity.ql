/**
 * @name Incorrect certificate revocation flag polarity
 * @description An insecure-mode flag is forwarded unchanged to a certificate revocation check.
 * @kind problem
 * @problem.severity warning
 * @precision high
 * @id factory/cs/revocation-flag-polarity
 * @tags security
 *       external/cwe/cwe-295
 */
import csharp

private predicate revocationSink(AssignExpr sink) {
  exists(Property p |
    p = sink.getLeftOperand().(PropertyAccess).getTarget() and
    p.getName() = "CheckCertificateRevocationList" and
    p.getDeclaringType().getName() = "HttpClientHandler" and
    p.getDeclaringType().getNamespace().getFullName() = "System.Net.Http"
  )
}

private predicate forwardsRevocationFlag(Constructor c, Parameter p) {
  exists(AssignExpr write, Field field, AssignExpr sink |
    c = write.getEnclosingCallable() and
    p = c.getAParameter() and
    p = write.getRightOperand().(ParameterAccess).getTarget() and
    field = write.getLeftOperand().(FieldAccess).getTarget() and
    field.isReadOnly() and
    revocationSink(sink) and
    field = sink.getRightOperand().(FieldAccess).getTarget()
  )
}

from ObjectCreation create, Parameter parameter, VariableAccess mode
where
  forwardsRevocationFlag(create.getTarget(), parameter) and
  mode = create.getArgumentForParameter(parameter) and
  mode.getTarget().getName().toLowerCase().regexpMatch("insecure(mode)?|allowinsecure|skip(cert|certificate)revocation(check)?")
select mode, "An insecure-mode flag controls a certificate revocation check with the opposite polarity."
