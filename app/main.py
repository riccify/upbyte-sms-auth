from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from app.admin import (
    SESSION_COOKIE,
    check_cloudflare_account,
    dashboard,
    form,
    hash_password,
    login_page,
    manual_allow_ip,
    redirect,
    require_admin,
    revoke_grant,
    save_cloudflare_account,
    save_protected_host,
    save_sender,
    setup_page,
    setup_qr_page,
    sign_session,
    verify_password,
)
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
    seed_from_legacy_config(db, config, settings)
    app.state.settings = settings
    app.state.config = config
    app.state.db = db
    app.state.admin_secret = settings.admin_secret or settings.code_secret or "development-admin-secret"
    app.state.service = SmsAllowService(
        config=config,
        db=db,
        code_secret=settings.code_secret or settings.seven_webhook_secret,
        public_base_url=settings.public_base_url,
    )
    yield


app = FastAPI(title="Upbyte SMS Auth", version="0.1.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
async def allow_form(request: Request) -> HTMLResponse:
    return HTMLResponse(
        render_allow_page(
            ip=client_ip(request),
        )
    )


@app.post("/verify")
async def verify_code(request: Request):
    code = await verify_form_data(request)
    try:
        ok, message = await request.app.state.service.verify_browser_code(
            code=code,
            browser_ip=client_ip(request),
        )
    except Exception as exc:
        ok, message = False, f"Cloudflare update failed: {exc}"

    return HTMLResponse(
        render_allow_page(
            ip=client_ip(request),
            message=message,
            message_tone="info" if ok else "error",
        ),
        status_code=200 if ok else 400,
    )


@app.get("/setup/{setup_token}", response_class=HTMLResponse)
async def sender_setup_qr(request: Request, setup_token: str) -> HTMLResponse:
    sender = request.app.state.db.get_sender_by_setup_token(setup_token)
    if not sender:
        return HTMLResponse("Setup link not found", status_code=404)
    return setup_qr_page(sender)


@app.get("/admin", response_class=HTMLResponse)
async def admin_home(request: Request):
    db = request.app.state.db
    if not db.admin_password_hash():
        return redirect("/admin/setup")
    if not require_admin(request):
        return login_page()
    return dashboard(db, request.app.state.settings.public_base_url)


@app.get("/admin/setup", response_class=HTMLResponse)
async def admin_setup_get(request: Request):
    if request.app.state.db.admin_password_hash():
        return redirect("/admin")
    return setup_page()


@app.post("/admin/setup")
async def admin_setup_post(request: Request):
    db = request.app.state.db
    if db.admin_password_hash():
        return redirect("/admin")
    data = await form(request)
    password = data.get("password", "")
    if len(password) < 10:
        return setup_page("Password must have at least 10 characters.")
    if password != data.get("password_confirm", ""):
        return setup_page("Passwords do not match.")
    db.set_admin_password_hash(hash_password(password))
    response = redirect("/admin")
    response.set_cookie(
        SESSION_COOKIE,
        sign_session(request.app.state.admin_secret),
        httponly=True,
        secure=True,
        samesite="lax",
    )
    return response


@app.post("/admin/login")
async def admin_login(request: Request):
    db = request.app.state.db
    data = await form(request)
    stored = db.admin_password_hash()
    if not stored or not verify_password(data.get("password", ""), stored):
        return login_page("Invalid password.")
    response = redirect("/admin")
    response.set_cookie(
        SESSION_COOKIE,
        sign_session(request.app.state.admin_secret),
        httponly=True,
        secure=True,
        samesite="lax",
    )
    return response


@app.get("/admin/logout")
async def admin_logout() -> RedirectResponse:
    response = redirect("/admin")
    response.delete_cookie(SESSION_COOKIE)
    return response


@app.post("/admin/cloudflare")
async def admin_cloudflare_save(request: Request):
    if not require_admin(request):
        return login_page()
    data = await form(request)
    try:
        message = await save_cloudflare_account(request.app.state.db, data)
        return dashboard(request.app.state.db, request.app.state.settings.public_base_url, message=message)
    except Exception as exc:
        return dashboard(request.app.state.db, request.app.state.settings.public_base_url, error=str(exc))


@app.post("/admin/cloudflare/check")
async def admin_cloudflare_check(request: Request):
    if not require_admin(request):
        return login_page()
    data = await form(request)
    try:
        message = await check_cloudflare_account(request.app.state.db, data.get("slug", ""))
        return dashboard(request.app.state.db, request.app.state.settings.public_base_url, message=message)
    except Exception as exc:
        return dashboard(request.app.state.db, request.app.state.settings.public_base_url, error=str(exc))


@app.post("/admin/hosts")
async def admin_hosts_save(request: Request):
    if not require_admin(request):
        return login_page()
    data = await form(request)
    try:
        message = await save_protected_host(
            request.app.state.db,
            data,
            request.app.state.settings.public_base_url,
        )
        return dashboard(request.app.state.db, request.app.state.settings.public_base_url, message=message)
    except Exception as exc:
        return dashboard(request.app.state.db, request.app.state.settings.public_base_url, error=str(exc))


@app.post("/admin/senders")
async def admin_senders_save(request: Request):
    if not require_admin(request):
        return login_page()
    data = await form(request)
    try:
        message = save_sender(request.app.state.db, data)
        return dashboard(request.app.state.db, request.app.state.settings.public_base_url, message=message)
    except Exception as exc:
        return dashboard(request.app.state.db, request.app.state.settings.public_base_url, error=str(exc))


@app.post("/admin/grants/revoke")
async def admin_grant_revoke(request: Request):
    if not require_admin(request):
        return login_page()
    data = await form(request)
    try:
        message = await revoke_grant(request.app.state.db, int(data.get("grant_id", "0")))
        return dashboard(request.app.state.db, request.app.state.settings.public_base_url, message=message)
    except Exception as exc:
        return dashboard(request.app.state.db, request.app.state.settings.public_base_url, error=str(exc))


@app.post("/admin/grants/allow")
async def admin_grant_allow(request: Request):
    if not require_admin(request):
        return login_page()
    data = await form(request)
    try:
        message = await manual_allow_ip(request.app.state.db, data)
        return dashboard(request.app.state.db, request.app.state.settings.public_base_url, message=message)
    except Exception as exc:
        return dashboard(request.app.state.db, request.app.state.settings.public_base_url, error=str(exc))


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


def seed_from_legacy_config(db: Database, config, settings) -> None:
    if settings.cloudflare_api_token and settings.cloudflare_account_id and not db.list_cloudflare_accounts():
        db.upsert_cloudflare_account(
            slug="upbyte",
            name="Upbyte",
            account_id=settings.cloudflare_account_id,
            api_token=settings.cloudflare_api_token,
            list_name="allow_upbyte",
        )
    if config.users_by_phone and not db.list_senders():
        user = next(iter(config.users_by_phone.values()))
        db.seed_sender_if_empty(
            name=user.name,
            phone=user.phone,
            totp_secret=user.totp_secret,
            setup_token=settings.totp_setup_token or "legacy-setup-token",
        )
    if db.get_cloudflare_account("upbyte") and not db.list_protected_hosts():
        hostnames = {
            "gitea": "gitea.upbyte.de",
            "kuma": "kuma.upbyte.de",
            "uptime": "uptime.upbyte.de",
            "srvup": "srvup.upbyte.de",
        }
        for page in config.pages:
            hostname = hostnames.get(page)
            if hostname:
                db.upsert_protected_host(account_slug="upbyte", hostname=hostname)
