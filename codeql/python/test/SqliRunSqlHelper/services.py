import db


def find_report(name):
    # `name` is a plain parameter here; only whole-program flow knows it came from a request.
    return db.run_sql(f"SELECT * FROM reports WHERE name = '{name}'")
