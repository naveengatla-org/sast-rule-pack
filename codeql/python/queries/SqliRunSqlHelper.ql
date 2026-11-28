/**
 * @name SQL injection through a project SQL helper (run_sql, execute_sql, raw_query)
 * @description User input from a web request (e.g. a FastAPI route parameter) reaches the
 *              SQL string of a project helper that runs raw SQL, possibly from another module.
 *              Fix: use a parameterized helper, e.g.
 *              run_sql_params("SELECT * FROM t WHERE name = ?", (name,)).
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision high
 * @id sast-pack/python/sqli-run-sql-helper
 * @tags security
 *       external/cwe/cwe-089
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.dataflow.new.RemoteFlowSources

/** A call to a project helper that runs a raw SQL string, recognized by its name. */
predicate isSqlHelperCall(DataFlow::CallCfgNode call) {
  exists(string name |
    name = call.getFunction().asExpr().(Name).getId()
    or
    name = call.getFunction().asExpr().(Attribute).getName()
  |
    name.regexpMatch("(?i)(run_sql|execute_sql|raw_query)")
  )
}

module SqlHelperConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }

  predicate isSink(DataFlow::Node sink) {
    exists(DataFlow::CallCfgNode call | isSqlHelperCall(call) and sink = call.getArg(0))
  }
}

module SqlHelperFlow = TaintTracking::Global<SqlHelperConfig>;

import SqlHelperFlow::PathGraph

from SqlHelperFlow::PathNode source, SqlHelperFlow::PathNode sink
where SqlHelperFlow::flowPath(source, sink)
select sink.getNode(), source, sink,
  "SQL string passed to a raw-SQL helper is built from $@. Use a parameterized query instead.",
  source.getNode(), "user input"
