/**
 * @name SCP uses a double-quote path transformation by default
 * @description A default SCP path transformation reaches a remote command without shell-safe quoting.
 * @kind problem
 * @problem.severity warning
 * @precision medium
 * @id factory/cs/scp-default-double-quote-transform
 * @tags security
 *       external/cwe/cwe-078
 */
import csharp

private predicate sshType(ValueOrRefType type, string namespace, string name) {
  type.getName() = name and type.getNamespace().getFullName() = namespace
}

private predicate remoteCommandUsesTransform(Field field) {
  exists(MethodCall send, MethodCall transform |
    sshType(send.getTarget().getDeclaringType(), "Renci.SshNet.Channels", "IChannelSession") and
    send.getTarget().getName() = "SendExecRequest" and
    sshType(transform.getTarget().getDeclaringType(), "Renci.SshNet", "IRemotePathTransformation") and
    transform.getTarget().getName() = "Transform" and
    transform.getQualifier().(FieldAccess).getTarget() = field and
    transform.getParent+() = send.getArgument(0)
  )
}

from AssignExpr assignment, Constructor constructor, Field field, MethodCall factory
where
  assignment.getEnclosingCallable() = constructor and
  assignment.getLeftOperand().(FieldAccess).getTarget() = field and
  constructor.getDeclaringType() = field.getDeclaringType() and
  assignment.getRightOperand() = factory and
  sshType(factory.getTarget().getDeclaringType(), "Renci.SshNet", "IServiceFactory") and
  factory.getTarget().getName() = "CreateRemotePathDoubleQuoteTransformation" and
  remoteCommandUsesTransform(field)
select factory, "Use a shell-safe default transformation for paths sent in an SCP command."
