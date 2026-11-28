/**
 * @name Server-side request forgery through an HTTP helper class
 * @description User input from a Spring request controls the URL of an outgoing HTTP
 *              request, possibly through a helper class in another file.
 *              Fix: check the host against an allow-list first, e.g.
 *              if (!ALLOWED_HOSTS.contains(URI.create(url).getHost())) throw ...
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.1
 * @precision high
 * @id sast-pack/java/ssrf-helper
 * @tags security
 *       external/cwe/cwe-918
 */

import java
import semmle.code.java.controlflow.Guards
import semmle.code.java.dataflow.FlowSources
import semmle.code.java.dataflow.TaintTracking

/**
 * Holds if `g` is `ALLOWED.contains(<... e ...>)` on a collection whose name looks like an
 * allow-list; `e` is then known to be allowed where `g` is true.
 */
predicate allowListCheck(Guard g, Expr e, boolean branch) {
  exists(MethodCall mc | g = mc |
    mc.getMethod().getName() = "contains" and
    mc.getQualifier().(VarAccess).getVariable().getName()
        .regexpMatch("(?i).*(allow|whitelist|permitted|trusted).*") and
    e = mc.getArgument(0).getAChildExpr*() and
    e instanceof VarAccess and
    branch = true
  )
}

module SsrfConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }

  predicate isSink(DataFlow::Node sink) {
    exists(MethodCall mc, Method m | mc.getMethod() = m and sink.asExpr() = mc.getArgument(0) |
      m.getDeclaringType()
          .getASourceSupertype*()
          .hasQualifiedName("org.springframework.web.client", "RestTemplate") and
      m.getName()
          .regexpMatch("getFor.*|postFor.*|put|patchForObject|delete|exchange|execute|headForHeaders|optionsForAllow")
      or
      m.getDeclaringType()
          .getASourceSupertype*()
          .getQualifiedName()
          .matches([
              "org.springframework.web.reactive.function.client.WebClient%",
              // RestClient (Spring Framework 6.1+): restClient.get().uri(url)
              "org.springframework.web.client.RestClient%"
            ]) and
      m.getName() = "uri"
    )
    or
    exists(ClassInstanceExpr c |
      c.getConstructedType().hasQualifiedName("java.net", "URL") and
      sink.asExpr() = c.getArgument(0)
    )
  }

  predicate isBarrier(DataFlow::Node node) {
    node = DataFlow::BarrierGuard<allowListCheck/3>::getABarrierNode()
    or
    // Numbers (e.g. Long.parseLong(id)) cannot redirect a request.
    node.getType() instanceof PrimitiveType or node.getType() instanceof BoxedType
  }
}

module SsrfFlow = TaintTracking::Global<SsrfConfig>;

import SsrfFlow::PathGraph

from SsrfFlow::PathNode source, SsrfFlow::PathNode sink
where SsrfFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "Outgoing request URL comes from $@. Check the host against an allow-list before the request.",
  source.getNode(), "user input"
