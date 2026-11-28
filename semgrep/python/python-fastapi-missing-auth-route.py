from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Security

from .auth import get_current_active_superuser, get_current_active_user, get_current_user
from .db import get_db

app = FastAPI()
router = APIRouter()
secure = APIRouter(dependencies=[Depends(get_current_user)])
CurrentUser = Annotated[dict, Depends(get_current_user)]
secure_app = FastAPI(dependencies=[Depends(get_current_user)])


# ruleid: python-fastapi-missing-auth-route
@app.get("/admin")
def admin():
    return {"admin": True}


# ruleid: python-fastapi-missing-auth-route
@router.delete("/items/{item_id}")
async def delete_item(item_id: int):
    return {"deleted": item_id}


# ruleid: python-fastapi-missing-auth-route
@app.post("/x")
def x(q: str, db=Depends(get_db)):
    return {"q": q}


# ok: python-fastapi-missing-auth-route
@app.get("/me")
def me(user=Depends(get_current_user)):
    return user


# ok: python-fastapi-missing-auth-route
@router.get("/items")
async def items(current_user: CurrentUser):
    return []


# ok: python-fastapi-missing-auth-route
@router.get("/users/{user_id}")
def read_user(user_id: int, user: Annotated[dict, Depends(get_current_user)]):
    return {"id": user_id}


# ok: python-fastapi-missing-auth-route
@secure.get("/reports")
def reports():
    return []


# ok: python-fastapi-missing-auth-route
@router.get("/all", dependencies=[Depends(get_current_active_superuser)])
def list_all():
    return []


# nosemgrep: python-fastapi-missing-auth-route -- public endpoint
@app.get("/health")
def health():
    return {"ok": True}


# ruleid: python-fastapi-missing-auth-route
@app.get("/users/{current_user_id}/orders")
def user_orders(current_user_id: int):
    return []


# FastAPI tutorial names (get_current_active_user), Security(), app-level dependencies.
# ok: python-fastapi-missing-auth-route
@app.get("/profile")
def profile(user: Annotated[dict, Depends(get_current_active_user)]):
    return user


# ok: python-fastapi-missing-auth-route
@app.get("/principal")
def principal_view(principal=Depends(get_current_active_user)):
    return principal


# ok: python-fastapi-missing-auth-route
@app.get("/scoped")
async def scoped(user=Security(get_current_active_user, scopes=["items"])):
    return user


# ok: python-fastapi-missing-auth-route
@secure_app.get("/dashboard")
def dashboard():
    return {}
