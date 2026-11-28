from fastapi import FastAPI, APIRouter, Request
from sqlalchemy import text

app = FastAPI()
router = APIRouter()


@app.get("/users")
def get_user(user_id: str, db=None):
    # ruleid: python-fastapi-sqli-taint
    db.execute(f"SELECT * FROM users WHERE id = {user_id}")


@router.get("/search")
async def search(q: str, cursor=None):
    # ruleid: python-fastapi-sqli-taint
    cursor.execute("SELECT * FROM items WHERE name = '" + q + "'")


@app.get("/report")
def report(name: str):
    # ruleid: python-fastapi-sqli-taint
    run_sql("SELECT * FROM r WHERE n = '%s'" % name)


@app.get("/report2")
async def report2(name: str):
    # ruleid: python-fastapi-sqli-taint
    return db.run_sql(f"SELECT * FROM r WHERE n = '{name}'")


@app.post("/raw")
async def raw(request: Request, cursor=None):
    body = await request.json()
    query = "DELETE FROM t WHERE id = " + body["id"]
    # ruleid: python-fastapi-sqli-taint
    cursor.execute(query)


@app.get("/ok1")
def ok1(user_id: str, cursor=None):
    # ok: python-fastapi-sqli-taint
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))


@app.get("/ok2")
def ok2(user_id: str, db=None):
    # ok: python-fastapi-sqli-taint
    db.execute(text("SELECT * FROM users WHERE id = :id"), {"id": user_id})


@app.get("/ok3")
def ok3(user_id: str, cursor=None):
    # ok: python-fastapi-sqli-taint
    cursor.execute(f"SELECT * FROM users WHERE id = {int(user_id)}")


@app.get("/ok-orm")
def ok_orm(user_id: int, db=None):
    # SQLAlchemy 2.0 query builder: values are bound parameters.
    # ok: python-fastapi-sqli-taint
    db.execute(select(User).where(User.id == user_id))
    # ok: python-fastapi-sqli-taint
    db.execute(update(User).where(User.id == user_id).values(name="x"))


def not_a_route(user_id, cursor):
    # ok: python-fastapi-sqli-taint
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
