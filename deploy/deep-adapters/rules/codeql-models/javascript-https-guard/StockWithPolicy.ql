/**
 * @name Client-side cross-site scripting with strict HTTPS guard
 * @description Tracks user input to a DOM sink while recognizing strict HTTPS validation for URL scheme control.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 7.8
 * @precision high
 * @id factory/js/xss-with-strict-https-guard
 * @tags security
 *       external/cwe/cwe-079
 *       external/cwe/cwe-116
 */
import javascript
import semmle.javascript.security.dataflow.DomBasedXssQuery
import StrictHttpsUrlPolicy
import DataFlow::DeduplicatePathGraph<DomBasedXssFlow::PathNode, DomBasedXssFlow::PathGraph>

from PathNode source, PathNode sink
where DomBasedXssFlow::flowPath(source.getAnOriginalPathNode(), sink.getAnOriginalPathNode())
select sink.getNode(), source, sink,
  sink.getNode().(Sink).getVulnerabilityKind() + " vulnerability due to $@.", source.getNode(),
  "user-provided value"
