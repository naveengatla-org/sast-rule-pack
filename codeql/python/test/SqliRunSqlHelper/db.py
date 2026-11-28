import sqlite3

conn = sqlite3.connect(":memory:")


def run_sql(sql):
    """Project helper that runs a raw SQL string."""
    return conn.execute(sql).fetchall()


def run_sql_params(sql, params):
    return conn.execute(sql, params).fetchall()
