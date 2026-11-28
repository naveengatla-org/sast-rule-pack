/**
 * @name SQL injection across controller, service and repository layers
 * @description User input from a Spring request reaches a SQL/JPQL query string, possibly
 *              through several classes and project query helpers (rawQuery, runSql, ...).
 *              Fix: use bind parameters, e.g.
 *              jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name).
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision high
 * @id sast-pack/java/sqli-cross-layer
 * @tags security
 *       external/cwe/cwe-089
 */

import java
import semmle.code.java.dataflow.FlowSources
import semmle.code.java.dataflow.TaintTracking

/** A project helper that runs a raw SQL string, recognized by its name. */
predicate isSqlHelper(Method m) {
  m.getName().regexpMatch("(?i)(run_?sql|execute_?sql|raw_?query)")
}

/** The query-string argument of a JDBC / Spring JDBC / JPA call. */
predicate isLibrarySqlArg(Expr arg) {
  exists(MethodCall mc, Method m |
    mc.getMethod() = m and arg = mc.getArgument(0)
  |
    m.getDeclaringType()
        .getASourceSupertype*()
        .hasQualifiedName("org.springframework.jdbc.core",
          ["JdbcTemplate", "NamedParameterJdbcTemplate"]) and
    m.getName().regexpMatch("query.*|update|batchUpdate|execute")
    or
    m.getDeclaringType().getASourceSupertype*().hasQualifiedName("java.sql", "Statement") and
    m.getName().regexpMatch("execute.*|addBatch")
    or
    m.getDeclaringType()
        .getASourceSupertype*()
        .hasQualifiedName(["javax.persistence", "jakarta.persistence"], "EntityManager") and
    m.getName() = ["createQuery", "createNativeQuery"]
    or
    // JdbcClient (Spring Framework 6.1+): jdbcClient.sql("...")
    m.getDeclaringType()
        .getASourceSupertype*()
        .hasQualifiedName("org.springframework.jdbc.core.simple", "JdbcClient") and
    m.getName() = "sql"
  )
}

module SqliConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }

  predicate isSink(DataFlow::Node sink) {
    // Report at the project helper call when there is one ...
    exists(MethodCall mc | isSqlHelper(mc.getMethod()) and sink.asExpr() = mc.getArgument(0))
    or
    // ... otherwise at the library call, but not inside the helper itself (avoids a
    // second alert for the same bug).
    isLibrarySqlArg(sink.asExpr()) and
    not isSqlHelper(sink.asExpr().getEnclosingCallable())
  }

  // Numbers (e.g. Integer.parseInt(id)) cannot carry SQL syntax.
  predicate isBarrier(DataFlow::Node node) {
    node.getType() instanceof PrimitiveType or node.getType() instanceof BoxedType
  }
}

module SqliFlow = TaintTracking::Global<SqliConfig>;

import SqliFlow::PathGraph

from SqliFlow::PathNode source, SqliFlow::PathNode sink
where SqliFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "SQL query built from $@. Use a bind parameter (?) instead of string concatenation.",
  source.getNode(), "user input"
