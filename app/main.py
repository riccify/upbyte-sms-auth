from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.cloudflare import CloudflareClient
from app.config import load_config
from app.db import Database
from app.service import SmsAllowService
from app.settings import get_settings
from app.seven import parse_inbound_sms, send_sms_reply, verify_webhook_signature


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    config = load_config(settings.config_path)
    db = Database(settings.db_path)
    cloudflare = CloudflareClient(settings.cloudflare_api_token, settings.cloudflare_account_id)
    app.state.settings = settings
    app.state.service = SmsAllowService(config=config, db=db, cloudflare=cloudflare)
    yield
    await cloudflare.close()


app = FastAPI(title="Upbyte SMS Auth", version="0.1.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/webhooks/seven")
async def seven_webhook(request: Request) -> JSONResponse:
    settings = request.app.state.settings
    sms, raw_body = await parse_inbound_sms(request, settings.max_body_bytes)
    verify_webhook_signature(settings.seven_webhook_secret, raw_body, dict(request.headers))

    try:
        message = await request.app.state.service.handle_sms(phone=sms.sender, text=sms.text)
        status = "ok"
    except ValueError as exc:
        message = f"ERROR: {exc}"
        status = "rejected"

    await send_sms_reply(
        api_key=settings.seven_api_key,
        sender=settings.seven_reply_from,
        to=sms.sender,
        text=message,
    )
    return JSONResponse({"status": status, "message": message})
