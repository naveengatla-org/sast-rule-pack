# An app with no auth scheme at all: the missing-auth rule must stay quiet.
from fastapi import FastAPI

app = FastAPI()


# ok: python-fastapi-missing-auth-route
@app.get("/owners")
def owners():
    return []


# ok: python-fastapi-missing-auth-route
@app.post("/owners")
async def add_owner(name: str):
    return {"name": name}
