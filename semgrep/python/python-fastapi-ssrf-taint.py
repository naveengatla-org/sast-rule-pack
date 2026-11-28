import httpx
import requests
from fastapi import FastAPI, APIRouter, HTTPException

app = FastAPI()
router = APIRouter()
ALLOWED_URLS = {"https://api.example.com/status"}
BASE = "https://api.example.com"


@app.get("/fetch")
def fetch(url: str):
    # ruleid: python-fastapi-ssrf-taint
    return requests.get(url).text


@router.get("/proxy")
async def proxy(target: str):
    async with httpx.AsyncClient() as client:
        # ruleid: python-fastapi-ssrf-taint
        r = await client.get(target)
    return r.text


@app.post("/ping")
def ping(host: str):
    # ruleid: python-fastapi-ssrf-taint
    return requests.post(f"http://{host}/x").status_code


@app.get("/session-fetch")
def session_fetch(url: str):
    with requests.Session() as http:
        # ruleid: python-fastapi-ssrf-taint
        return http.get(url).text


@app.delete("/items/{item_id}")
def delete_item(item_id: int, session=None):
    # A database session (SQLAlchemy/SQLModel), not an HTTP client.
    item = session.get(Item, item_id)
    # ok: python-fastapi-ssrf-taint
    session.delete(item)


@app.get("/ok-fixed")
def ok_fixed(url: str):
    # ok: python-fastapi-ssrf-taint
    return requests.get("https://api.example.com/fixed").text


@app.get("/ok-allowlist")
def ok_allowlist(url: str):
    if url not in ALLOWED_URLS:
        raise HTTPException(400, "URL not allowed")
    # ok: python-fastapi-ssrf-taint
    return requests.get(url).text


@app.get("/ok-int")
def ok_int(item_id: str):
    # ok: python-fastapi-ssrf-taint
    return requests.get(BASE + "/v1/" + str(int(item_id))).text
