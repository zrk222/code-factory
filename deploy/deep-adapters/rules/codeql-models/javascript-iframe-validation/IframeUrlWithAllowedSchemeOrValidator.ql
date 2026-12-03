/**
 * @name Caller-supplied iframe URL without an explicit URL check
 * @description An exported function forwards a caller-supplied URL to an iframe without a checked URL validator or an explicit HTTPS scheme guard.
 * @kind problem
 * @problem.severity warning
 * @precision medium
 * @id js/factory-iframe-url-without-validator
 * @tags security
 *       external/cwe/cwe-079
 */
import javascript
import semmle.javascript.security.FunctionalityFromUntrustedSource

private class ImportedUrlValidator extends DataFlow::CallNode {
  ImportedUrlValidator() { this = API::moduleImport("validator/lib/isURL").getACall() }

  predicate blocksExpr(boolean outcome, Expr value) {
    outcome = true and value = this.getArgument(0).asExpr()
  }
}

private class HttpsSchemeGuard extends StringOps::StartsWith {
  HttpsSchemeGuard() { this.getSubstring().getStringValue() = "https://" }

  predicate blocksExpr(boolean outcome, Expr value) {
    outcome = this.getPolarity() and value = this.getBaseString().asExpr()
  }
}

private module FrameInputConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    exists(ExportNamedDeclaration exported, FunctionDeclStmt fn |
      fn = exported.getOperand() and source = DataFlow::parameterNode(fn.getAParameter())
    )
  }

  predicate isSink(DataFlow::Node sink) {
    DynamicCreation::isAssignedToSrcAttribute("iframe", sink)
  }

  predicate isBarrier(DataFlow::Node node) {
    node = DataFlow::MakeBarrierGuard<ImportedUrlValidator>::getABarrierNode() or
    node = DataFlow::MakeBarrierGuard<HttpsSchemeGuard>::getABarrierNode()
  }
}

private module FrameInputFlow = DataFlow::Global<FrameInputConfig>;

from DataFlow::Node source, DataFlow::Node sink
where FrameInputFlow::flow(source, sink)
select source, "This caller-supplied address reaches an iframe without a checked URL validator or HTTPS scheme guard at $@.", sink, "this assignment"
