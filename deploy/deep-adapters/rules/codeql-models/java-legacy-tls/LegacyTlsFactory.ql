/**
 * @name SVConfigurator legacy certificate verification mode
 * @description The legacy two-argument factory overload selects a trust-all TLS client.
 * @kind problem
 * @problem.severity warning
 * @precision high
 * @id factory/java/svconfigurator-legacy-tls
 * @tags security
 *       external/cwe/cwe-295
 */
import java

from MethodCall call
where
  call.getNumArgument() = 2 and
  call.getMethod().getName() = "createCommandExecutor" and
  call.getMethod().getDeclaringType().hasQualifiedName(
    "com.microfocus.sv.svconfigurator.serverclient.impl", "CommandExecutorFactory"
  )
select call, "This legacy overload creates a client that skips certificate verification. Use an explicit verified trust policy."
