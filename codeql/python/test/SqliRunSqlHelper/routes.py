from fastapi import FastAPI

import db
import services

app = FastAPI()


@app.get("/report")
def report(name: str):
    return services.find_report(name)


@app.get("/report/safe")
def report_safe(name: str):
    return db.run_sql_params("SELECT * FROM reports WHERE name = ?", (name,))
