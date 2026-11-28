import json
import pickle

import yaml
from fastapi import FastAPI, Request

app = FastAPI()


@app.post("/import")
async def import_data(request: Request):
    # ruleid: python-fastapi-deser-untrusted
    return pickle.loads(await request.body())


@app.post("/config")
def load_config(payload: str):
    # ruleid: python-fastapi-deser-untrusted
    return yaml.load(payload)


@app.post("/config2")
def load_config2(data: str):
    # ruleid: python-fastapi-deser-untrusted
    return yaml.load(data, Loader=yaml.Loader)


@app.post("/ok-safe-load")
def ok_safe_load(payload: str):
    # ok: python-fastapi-deser-untrusted
    return yaml.safe_load(payload)


@app.post("/ok-safeloader")
def ok_safeloader(payload: str):
    # ok: python-fastapi-deser-untrusted
    return yaml.load(payload, Loader=yaml.SafeLoader)


@app.post("/ok-json")
def ok_json(payload: str):
    # ok: python-fastapi-deser-untrusted
    return json.loads(payload)


@app.get("/ok-model")
def ok_model(name: str):
    # ok: python-fastapi-deser-untrusted
    model = pickle.loads(open("model.pkl", "rb").read())
    return {"name": name, "model": str(model)}
