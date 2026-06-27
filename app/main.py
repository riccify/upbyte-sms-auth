from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from app.cloudflare import CloudflareClient
from app.config import load_config
from app.db import Database
from app.service import SmsAllowService
from app.settings import get_settings
from app.seven import parse_inbound_sms, send_sms_reply, verify_webhook_signature
from app.web import client_ip, render_allow_page, verify_form_data


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    config = load_config(settings.config_path)
    db = Database(settings.db_path)
    cloudflare = CloudflareClient(settings.cloudflare_api_token, settings.cloudflare_account_id)
    app.state.settings = settings
    app.state.config = config
    app.state.service = SmsAllowService(
        config=config,
        db=db,
        cloudflare=cloudflare,
        code_secret=settings.code_secret or settings.seven_webhook_secret,
        public_base_url=settings.public_base_url,
    )
    yield
    await cloudflare.close()


app = FastAPI(title="Upbyte SMS Auth", version="0.1.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
async def allow_form(request: Request) -> HTMLResponse:
    settings = request.app.state.settings
    config = request.app.state.config
    return HTMLResponse(
        render_allow_page(
            ip=client_ip(request),
            pages=sorted(config.pages),
            setup_enabled=bool(settings.totp_setup_token),
            setup_token=request.query_params.get("setup_token", ""),
            configured_setup_token=settings.totp_setup_token,
            users=list(config.users_by_phone.values()),
        )
    )


@app.post("/verify")
async def verify_code(request: Request):
    code = await verify_form_data(request)
    ok, message, next_url = await request.app.state.service.verify_browser_code(
        code=code,
        browser_ip=client_ip(request),
    )
    if ok and next_url:
        return RedirectResponse(next_url, status_code=303)

    settings = request.app.state.settings
    config = request.app.state.config
    return HTMLResponse(
        render_allow_page(
            ip=client_ip(request),
            pages=sorted(config.pages),
            message=message,
            message_tone="error",
            setup_enabled=bool(settings.totp_setup_token),
            setup_token="",
            configured_setup_token=settings.totp_setup_token,
            users=list(config.users_by_phone.values()),
        ),
        status_code=400,
    )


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
