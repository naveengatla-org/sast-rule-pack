import logging

from fastapi import FastAPI

app = FastAPI()
logger = logging.getLogger(__name__)
log = logging.getLogger("audit")


class Settings:
    AWS_SECRET = "AKIAFAKEFAKEFAKEFAKE"


settings = Settings()


@app.post("/login")
def login(username: str, password: str):
    # ruleid: python-fastapi-secrets-in-logs-sensitive-name
    logger.info("login %s", password)
    # ok: python-fastapi-secrets-in-logs-sensitive-name
    logger.info("login ok for %s", username)
    # ok: python-fastapi-secrets-in-logs-sensitive-name
    logger.info("password reset requested")


@app.get("/token")
async def token_info(api_token: str, user=None):
    # ruleid: python-fastapi-secrets-in-logs-sensitive-name
    logging.debug(f"token={api_token}")
    # ruleid: python-fastapi-secrets-in-logs-sensitive-name
    log.warning("key: " + user.secret_key)
    # ok: python-fastapi-secrets-in-logs-sensitive-name
    logger.info("token length %d", len(api_token))


def startup():
    # ruleid: python-fastapi-secrets-in-logs-sensitive-name
    logger.error("creds %s", settings.AWS_SECRET)
    # ok: python-fastapi-secrets-in-logs-sensitive-name
    logger.info("loaded %d settings", 3)
