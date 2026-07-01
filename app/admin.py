import base64
import hashlib
import hmac
import html
import ipaddress
import re
import secrets
from typing import Any
from urllib.parse import quote
from zoneinfo import ZoneInfo

import pyotp
from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse

from app.cloudflare import CloudflareClient
from app.commands import TIME_VALUES
from app.config import normalize_phone
from app.db import Database, parse_iso, utcnow
from app.web import qr_data_uri


SESSION_COOKIE = "sms_allow_admin"
LOCAL_TIMEZONE = ZoneInfo("Europe/Berlin")


def clean_slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9_-]+", "-", value.strip().lower()).strip("-")
    if not slug:
        raise ValueError("slug is required")
    return slug[:48]


def clean_hostname(value: str) -> str:
    hostname = value.strip().lower().rstrip(".")
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", hostname):
        raise ValueError("invalid hostname")
    return hostname


def clean_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError("invalid IP address") from exc


def format_datetime(value: str) -> str:
    try:
        dt = parse_iso(value)
    except ValueError:
        return value
    return dt.astimezone(LOCAL_TIMEZONE).strftime("%d.%m.%Y %H:%M Uhr")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 240_000)
    return "pbkdf2_sha256$240000$" + b64(salt) + "$" + b64(digest)


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, rounds, salt, digest = stored.split("$", 3)
    except ValueError:
        return False
    if algorithm != "pbkdf2_sha256":
        return False
    expected = hashlib.pbkdf2_hmac("sha256", password.encode(), ub64(salt), int(rounds))
    return hmac.compare_digest(expected, ub64(digest))


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def ub64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def sign_session(secret: str) -> str:
    nonce = secrets.token_urlsafe(18)
    sig = hmac.new(secret.encode(), nonce.encode(), hashlib.sha256).hexdigest()
    return f"{nonce}.{sig}"


def valid_session(secret: str, value: str | None) -> bool:
    if not value or "." not in value:
        return False
    nonce, sig = value.rsplit(".", 1)
    expected = hmac.new(secret.encode(), nonce.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def require_admin(request: Request) -> bool:
    db: Database = request.app.state.db
    if not db.admin_password_hash():
        return False
    return valid_session(request.app.state.admin_secret, request.cookies.get(SESSION_COOKIE))


async def form(request: Request) -> dict[str, str]:
    data = await request.form()
    return {key: str(value).strip() for key, value in data.items()}


def redirect(path: str) -> RedirectResponse:
    return RedirectResponse(path, status_code=303)


def render_admin_shell(title: str, body: str, *, message: str = "", error: str = "") -> HTMLResponse:
    notice = ""
    if message:
        notice = f'<div class="notice">{html.escape(message)}</div>'
    if error:
        notice = f'<div class="notice error">{html.escape(error)}</div>'
    return HTMLResponse(
        f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{html.escape(title)} · Upbyte Access</title>
  <style>
    :root {{
      --dark:#0f1115; --panel:#14161c; --slate:#1a1d24; --border:rgba(255,255,255,.1);
      --text:rgba(255,255,255,.94); --muted:rgba(255,255,255,.58); --cyan:#00c8f0;
      --error:#ef4444; --ok:#22c55e;
      font-family:"DM Sans",system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
    }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; background:var(--dark); color:var(--text); padding:26px; }}
    main {{ max-width:1180px; margin:0 auto; display:grid; gap:18px; }}
    header {{ display:flex; align-items:center; justify-content:space-between; gap:16px; }}
    h1 {{ margin:0; font-size:clamp(1.8rem,4vw,3rem); }}
    h2 {{ margin:0 0 12px; font-size:1.15rem; }}
    a {{ color:var(--cyan); }}
    .grid {{ display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:18px; }}
    .panel {{ background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:18px; }}
    .wide {{ grid-column:1 / -1; }}
    form {{ display:grid; gap:10px; }}
    label span {{ display:block; color:var(--muted); font-size:.78rem; margin-bottom:5px; }}
    input, select {{
      width:100%; height:42px; border:1px solid var(--border); border-radius:6px; padding:8px 10px;
      background:var(--slate); color:var(--text); outline:none;
    }}
    button {{
      min-height:40px; border:1px solid rgba(0,200,240,.34); border-radius:4px;
      background:var(--cyan); color:#071013; font-weight:800; padding:9px 13px; cursor:pointer;
    }}
    button.danger {{ background:var(--error); border-color:rgba(239,68,68,.45); color:#fff; }}
    table {{ width:100%; border-collapse:collapse; }}
    th,td {{ text-align:left; padding:9px 8px; border-top:1px solid var(--border); vertical-align:top; }}
    th {{ color:var(--muted); font-size:.76rem; font-weight:600; }}
    code {{ color:var(--cyan); background:rgba(0,200,240,.08); padding:2px 5px; border-radius:5px; }}
    .notice {{ background:rgba(34,197,94,.12); border:1px solid rgba(34,197,94,.26); padding:11px; border-radius:8px; }}
    .notice.error {{ background:rgba(239,68,68,.1); border-color:rgba(239,68,68,.25); color:#fecaca; }}
    .muted {{ color:var(--muted); }}
    @media (max-width:820px) {{ body {{ padding:16px; }} .grid {{ grid-template-columns:1fr; }} header {{ align-items:flex-start; flex-direction:column; }} }}
  </style>
</head>
<body>
<main>
  <header>
    <div>
      <p class="muted">Upbyte Access Admin</p>
      <h1>{html.escape(title)}</h1>
    </div>
    <nav><a href="/admin">Dashboard</a> · <a href="/admin/logout">Logout</a></nav>
  </header>
  {notice}
  {body}
</main>
</body>
</html>"""
    )


def login_page(error: str = "") -> HTMLResponse:
    return render_admin_shell(
        "Login",
        """
        <section class="panel">
          <form method="post" action="/admin/login">
            <label><span>Password</span><input type="password" name="password" autofocus /></label>
            <button type="submit">Login</button>
          </form>
        </section>
        """,
        error=error,
    )


def setup_page(error: str = "") -> HTMLResponse:
    return render_admin_shell(
        "Set Admin Password",
        """
        <section class="panel">
          <form method="post" action="/admin/setup">
            <label><span>New password</span><input type="password" name="password" autofocus /></label>
            <label><span>Repeat password</span><input type="password" name="password_confirm" /></label>
            <button type="submit">Create admin</button>
          </form>
        </section>
        """,
        error=error,
    )


def dashboard(db: Database, base_url: str, *, message: str = "", error: str = "") -> HTMLResponse:
    accounts = db.list_cloudflare_accounts()
    hosts = db.list_protected_hosts()
    senders = db.list_senders()
    active_grants = db.active_grants()
    account_options = "".join(
        f'<option value="{html.escape(row["slug"])}">{html.escape(row["slug"])}</option>'
        for row in accounts
    )
    account_rows = "".join(
        f"""
        <tr>
          <td><code>{html.escape(row['slug'])}</code></td>
          <td>{html.escape(row['name'])}</td>
          <td><code>{html.escape(row['account_id'])}</code></td>
          <td><code>{html.escape(row['list_name'])}</code></td>
          <td>
            <form method="post" action="/admin/cloudflare/check">
              <input type="hidden" name="slug" value="{html.escape(row['slug'])}" />
              <button type="submit">Check</button>
            </form>
          </td>
        </tr>
        """
        for row in accounts
    ) or '<tr><td colspan="5" class="muted">No Cloudflare accounts yet.</td></tr>'
    host_rows = "".join(
        f"""
        <tr>
          <td>{html.escape(row['hostname'])}</td>
          <td><code>{html.escape(row['account_slug'])}</code></td>
          <td>{'enabled' if row['enabled'] else 'disabled'}</td>
          <td><code>{html.escape(row['rule_id'] or '')}</code></td>
        </tr>
        """
        for row in hosts
    ) or '<tr><td colspan="4" class="muted">No protected hosts yet.</td></tr>'
    sender_rows = "".join(
        f"""
        <tr>
          <td>{html.escape(row['name'])}</td>
          <td><code>{html.escape(row['phone'])}</code></td>
          <td><a href="{base_url}/setup/{quote(row['setup_token'])}">Private QR link</a></td>
        </tr>
        """
        for row in senders
    ) or '<tr><td colspan="3" class="muted">No senders yet.</td></tr>'
    grant_rows = "".join(
        f"""
        <tr>
          <td><code>{html.escape(row['account_slug'] or row['page'])}</code></td>
          <td><code>{html.escape(row['ip'])}</code></td>
          <td>{html.escape(row['requester_name'])}<br><span class="muted">{html.escape(row['requester_phone'])}</span></td>
          <td><code>{html.escape(format_datetime(row['expires_at']))}</code></td>
          <td>
            <form method="post" action="/admin/grants/revoke">
              <input type="hidden" name="grant_id" value="{int(row['id'])}" />
              <button type="submit" class="danger">Remove</button>
            </form>
          </td>
        </tr>
        """
        for row in active_grants
    ) or '<tr><td colspan="5" class="muted">No active allowlisted IPs.</td></tr>'
    return render_admin_shell(
        "Dashboard",
        f"""
        <section class="grid">
          <article class="panel">
            <h2>Add Cloudflare Account</h2>
            <form method="post" action="/admin/cloudflare">
              <label><span>Slug used in SMS</span><input name="slug" placeholder="upbyte" /></label>
              <label><span>Name</span><input name="name" placeholder="Upbyte" /></label>
              <label><span>Account ID</span><input name="account_id" /></label>
              <label><span>API token</span><input name="api_token" type="password" /></label>
              <label><span>IP list name</span><input name="list_name" value="allow_upbyte" /></label>
              <button type="submit">Save account</button>
            </form>
          </article>

          <article class="panel">
            <h2>Add Sender</h2>
            <form method="post" action="/admin/senders">
              <label><span>Name</span><input name="name" placeholder="Rick" /></label>
              <label><span>Phone</span><input name="phone" placeholder="+4917..." /></label>
              <button type="submit">Create QR link</button>
            </form>
          </article>

          <article class="panel wide">
            <h2>Protect Host</h2>
            <form method="post" action="/admin/hosts">
              <label><span>Cloudflare account</span><select name="account_slug">{account_options}</select></label>
              <label><span>Hostname</span><input name="hostname" placeholder="gitea.upbyte.de" /></label>
              <button type="submit">Create or update WAF rule</button>
            </form>
          </article>

          <article class="panel wide">
            <h2>Manual Allow</h2>
            <form method="post" action="/admin/grants/allow">
              <label><span>Cloudflare account</span><select name="account_slug">{account_options}</select></label>
              <label><span>IP address</span><input name="ip" placeholder="178.203.24.2" /></label>
              <label><span>Expires after</span>
                <select name="time">
                  <option value="1h">1 hour</option>
                  <option value="1d">1 day</option>
                  <option value="1w">1 week</option>
                  <option value="1m">1 month</option>
                </select>
              </label>
              <button type="submit">Allow IP</button>
            </form>
          </article>
        </section>

        <section class="panel wide">
          <h2>Cloudflare Accounts</h2>
          <table><thead><tr><th>Slug</th><th>Name</th><th>Account ID</th><th>List</th><th></th></tr></thead><tbody>{account_rows}</tbody></table>
        </section>
        <section class="panel wide">
          <h2>Active Allowlist</h2>
          <table><thead><tr><th>Account</th><th>IP</th><th>Sender</th><th>Expires</th><th></th></tr></thead><tbody>{grant_rows}</tbody></table>
        </section>
        <section class="panel wide">
          <h2>Protected Hosts</h2>
          <table><thead><tr><th>Hostname</th><th>Account</th><th>Status</th><th>Rule ID</th></tr></thead><tbody>{host_rows}</tbody></table>
        </section>
        <section class="panel wide">
          <h2>Senders</h2>
          <table><thead><tr><th>Name</th><th>Phone</th><th>Authenticator</th></tr></thead><tbody>{sender_rows}</tbody></table>
        </section>
        """,
        message=message,
        error=error,
    )


def setup_qr_page(sender: Any) -> HTMLResponse:
    uri = pyotp.TOTP(sender["totp_secret"]).provisioning_uri(
        name=sender["phone"],
        issuer_name="Upbyte SMS Auth",
    )
    qr = qr_data_uri(uri)
    return render_admin_shell(
        "Authenticator Setup",
        f"""
        <section class="panel">
          <h2>{html.escape(sender['name'])}</h2>
          <p class="muted"><code>{html.escape(sender['phone'])}</code></p>
          <img src="{qr}" alt="Authenticator QR code" style="width:240px;height:240px;background:#fff;padding:8px;border-radius:8px" />
          <p class="muted">SMS format: <code>allow upbyte 178.203.24.2 1h 123456</code></p>
        </section>
        """,
    )


async def save_cloudflare_account(db: Database, data: dict[str, str]) -> str:
    slug = clean_slug(data.get("slug", ""))
    name = data.get("name") or slug
    account_id = data.get("account_id", "")
    api_token = data.get("api_token", "")
    list_name = clean_slug(data.get("list_name", "allow_upbyte")).replace("-", "_")
    if not account_id or not api_token:
        raise ValueError("account id and api token are required")

    client = CloudflareClient(api_token, account_id)
    try:
        await client.verify_token()
        await client.ensure_ip_list(list_name, description=f"SMS allowlist for {slug}")
    finally:
        await client.close()
    db.upsert_cloudflare_account(
        slug=slug,
        name=name,
        account_id=account_id,
        api_token=api_token,
        list_name=list_name,
    )
    return f"Cloudflare account {slug} saved and token checked."


async def check_cloudflare_account(db: Database, slug: str) -> str:
    account = db.get_cloudflare_account(clean_slug(slug))
    if not account:
        raise ValueError("account not found")
    client = CloudflareClient(account["api_token"], account["account_id"])
    try:
        await client.verify_token()
        await client.ensure_ip_list(account["list_name"])
        zones = await client.list_zones()
    finally:
        await client.close()
    return f"Token ok. Readable zones: {len(zones)}. List: {account['list_name']}."


async def save_protected_host(db: Database, data: dict[str, str], allow_page_url: str) -> str:
    account_slug = clean_slug(data.get("account_slug", ""))
    hostname = clean_hostname(data.get("hostname", ""))
    account = db.get_cloudflare_account(account_slug)
    if not account:
        raise ValueError("Cloudflare account not found")
    client = CloudflareClient(account["api_token"], account["account_id"])
    try:
        await client.ensure_ip_list(account["list_name"])
        zone_id, ruleset_id, rule_id = await client.ensure_waf_block_rule(
            hostname=hostname,
            list_name=account["list_name"],
            allow_page_url=allow_page_url,
        )
    finally:
        await client.close()
    db.upsert_protected_host(account_slug=account_slug, hostname=hostname)
    db.update_protected_host_rule(
        hostname=hostname,
        zone_id=zone_id,
        ruleset_id=ruleset_id,
        rule_id=rule_id,
    )
    return f"WAF rule for {hostname} is active."


def save_sender(db: Database, data: dict[str, str]) -> str:
    name = data.get("name", "").strip()
    phone = normalize_phone(data.get("phone", ""))
    if not name or not phone:
        raise ValueError("name and phone are required")
    db.add_sender(
        name=name,
        phone=phone,
        totp_secret=pyotp.random_base32(),
        setup_token=secrets.token_urlsafe(32),
    )
    return f"Sender {phone} saved. Use the private QR link below."


async def manual_allow_ip(db: Database, data: dict[str, str]) -> str:
    account_slug = clean_slug(data.get("account_slug", ""))
    ip = clean_ip(data.get("ip", ""))
    time_value = data.get("time", "").lower()
    if time_value not in TIME_VALUES:
        raise ValueError("time must be one of: 1h, 1d, 1w, 1m")

    account = db.get_cloudflare_account(account_slug)
    if not account:
        raise ValueError("Cloudflare account not found")

    expires_at = utcnow() + TIME_VALUES[time_value]
    client = CloudflareClient(account["api_token"], account["account_id"])
    try:
        list_item_id = await client.add_ip(
            list_name=account["list_name"],
            ip=ip,
            comment=f"manual admin allow for {account_slug}",
        )
    finally:
        await client.close()

    db.upsert_grant(
        page=account_slug,
        account_slug=account_slug,
        ip=ip,
        list_name=account["list_name"],
        list_item_id=list_item_id,
        requester_phone="admin",
        requester_name="Admin",
        expires_at=expires_at,
    )
    return f"Allowed {ip} for {account_slug} until {format_datetime(expires_at.isoformat())}."


async def revoke_grant(db: Database, grant_id: int) -> str:
    grant = db.get_grant(grant_id)
    if not grant:
        raise ValueError("grant not found")
    if grant["revoked_at"]:
        return "Grant was already removed."

    account_slug = grant["account_slug"] or grant["page"]
    account = db.get_cloudflare_account(account_slug)
    if not account:
        raise ValueError("Cloudflare account not found")

    client = CloudflareClient(account["api_token"], account["account_id"])
    try:
        await client.remove_ip(
            list_name=grant["list_name"],
            ip=grant["ip"],
            list_item_id=grant["list_item_id"],
        )
    finally:
        await client.close()

    db.mark_revoked(grant_id)
    return f"Removed {grant['ip']} from {account_slug}."
