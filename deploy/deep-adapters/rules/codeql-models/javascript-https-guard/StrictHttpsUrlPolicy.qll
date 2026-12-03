import javascript
import semmle.javascript.security.dataflow.DomBasedXssCustomizations::DomBasedXss

private predicate strictLiteralHttpsOptions(ObjectExpr options) {
  options.getNumProperty() = 2 and
  forall(Property p | p = options.getAProperty() |
    not p.isComputed() and p.getName() = ["protocols", "require_protocol"]
  ) and
  options.getPropertyByName("require_protocol").getInit().(BooleanLiteral).getValue() = "true" and
  exists(ArrayExpr protocols |
    protocols = options.getPropertyByName("protocols").getInit() and
    protocols.getSize() = 1 and
    protocols.getElement(0).(StringLiteral).getValue() = "https"
  )
}

private class StrictHttpsGuard extends BarrierGuard {
  StrictHttpsGuard() {
    this = DataFlow::moduleImport("validator/lib/isURL").getACall() and
    strictLiteralHttpsOptions(this.(DataFlow::CallNode).getArgument(1).asExpr())
  }

  override predicate blocksExpr(boolean outcome, Expr e, FlowState state) {
    outcome = true and state.isTaintedPrefix() and
    e = this.(DataFlow::CallNode).getArgument(0).asExpr()
  }
}
