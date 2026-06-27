import base64
import html
from io import BytesIO
from urllib.parse import quote

import pyotp
import qrcode
from fastapi import Request

from app.config import UserConfig


def client_ip(request: Request) -> str:
    cf_ip = request.headers.get("cf-connecting-ip")
    if cf_ip:
        return cf_ip.strip()

    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",", 1)[0].strip()

    if request.client:
        return request.client.host
    return "unknown"


async def verify_form_data(request: Request) -> str:
    form = await request.form()
    return str(form.get("code", "")).strip()


def render_allow_page(
    *,
    ip: str,
    pages: list[str],
    users: list[UserConfig],
    setup_enabled: bool,
    setup_token: str,
    configured_setup_token: str,
    message: str = "",
    message_tone: str = "info",
) -> str:
    setup_qr = ""
    if setup_enabled and configured_setup_token and setup_token == configured_setup_token and users:
        setup_qr = qr_data_uri(
            pyotp.TOTP(users[0].totp_secret).provisioning_uri(
                name=users[0].phone,
                issuer_name="Upbyte SMS Auth",
            )
        )

    page_list = ", ".join(html.escape(page) for page in pages)
    message_html = ""
    if message:
        message_html = f'<div class="notice {html.escape(message_tone)}">{html.escape(message)}</div>'

    qr_block = (
        f"""
        <div class="qr-wrap">
          <img src="{setup_qr}" alt="Authenticator setup QR code" />
        </div>
        <p class="muted">Scan the setup code with your authenticator app.</p>
        """
        if setup_qr
        else """
        <div class="qr-placeholder">
          <span></span>
          <strong>Authenticator setup locked</strong>
        </div>
        <p class="muted">The setup QR is only shown with a private setup link.</p>
        """
    )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Upbyte Access</title>
  <style>
    :root {{
      --void: #08090c;
      --dark: #0f1115;
      --graphite: #14161c;
      --slate: #1a1d24;
      --cyan: #00c8f0;
      --cyan-soft: rgba(0, 200, 240, 0.12);
      --success: #22c55e;
      --error: #ef4444;
      --text: rgba(255, 255, 255, 0.95);
      --secondary: rgba(255, 255, 255, 0.7);
      --muted: rgba(255, 255, 255, 0.5);
      --dim: rgba(255, 255, 255, 0.35);
      --border: rgba(240, 242, 247, 0.1);
      font-family: "DM Sans", system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      color: var(--text);
      background: var(--dark);
    }}
    * {{ box-sizing: border-box; }}
    html, body {{ margin: 0; min-height: 100%; background: var(--dark); }}
    body {{ min-height: 100vh; display: grid; place-items: center; padding: 28px; }}
    .shell {{ width: min(1040px, 100%); display: grid; gap: 18px; }}
    .topbar {{
      display: flex; align-items: flex-start; justify-content: space-between; gap: 24px;
    }}
    .eyebrow {{
      margin: 0; color: var(--cyan); font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      text-transform: uppercase; font-size: 0.68rem; letter-spacing: 0.1em;
    }}
    h1 {{ margin: 4px 0; font-size: clamp(2rem, 5vw, 3.4rem); letter-spacing: 0; }}
    p {{ color: var(--secondary); }}
    .context {{
      min-width: 230px; display: flex; gap: 12px; align-items: center; padding: 12px 14px;
      background: var(--graphite); border: 1px solid var(--border); border-radius: 8px;
    }}
    .pulse {{ width: 10px; height: 10px; border-radius: 50%; background: var(--success); box-shadow: 0 0 0 6px rgba(34,197,94,.12); }}
    .context strong, .context small {{ display: block; }}
    .context small {{ color: var(--muted); margin-top: 2px; }}
    .grid {{ display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(300px, .85fr); gap: 18px; }}
    .panel {{
      background: var(--graphite); border: 1px solid var(--border); border-radius: 8px; padding: 22px;
    }}
    .panel h2 {{ margin: 4px 0 10px; font-size: 1.35rem; }}
    label span {{
      display: block; margin-bottom: 7px; color: var(--dim); font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      text-transform: uppercase; font-size: 0.68rem; letter-spacing: .05em;
    }}
    input {{
      width: 100%; height: 54px; border: 1px solid rgba(240,242,247,.16); background: var(--slate);
      color: var(--text); border-radius: 8px; padding: 12px 14px; outline: none;
      font-size: 1.3rem; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .12em;
    }}
    input:focus {{ border-color: var(--cyan); box-shadow: 0 0 0 2px rgba(0,200,240,.16); }}
    button {{
      display: inline-flex; align-items: center; justify-content: center; min-height: 42px; padding: 10px 16px;
      border-radius: 4px; border: 1px solid rgba(0,200,240,.35); background: var(--cyan); color: var(--void);
      font-weight: 800; margin-top: 12px;
    }}
    code {{
      color: var(--cyan); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .86rem;
      background: rgba(0,200,240,.08); border: 1px solid rgba(0,200,240,.14); border-radius: 6px; padding: 2px 5px;
    }}
    .details {{ display: grid; gap: 10px; margin-top: 18px; }}
    .row {{ display: flex; justify-content: space-between; gap: 16px; padding: 12px 0; border-top: 1px solid var(--border); }}
    .row span {{ color: var(--muted); }}
    .row strong {{ text-align: right; }}
    .notice {{ margin-bottom: 14px; padding: 12px 14px; border-radius: 8px; border: 1px solid var(--border); }}
    .notice.error {{ color: #fecaca; background: rgba(239,68,68,.1); border-color: rgba(239,68,68,.22); }}
    .notice.info {{ color: var(--secondary); background: var(--slate); }}
    .qr-wrap, .qr-placeholder {{
      min-height: 252px; display: grid; place-items: center; background: var(--slate);
      border: 1px solid var(--border); border-radius: 8px; margin-top: 14px;
    }}
    .qr-wrap img {{ width: 220px; height: 220px; border-radius: 6px; }}
    .qr-placeholder {{ color: var(--muted); text-align: center; padding: 24px; }}
    .qr-placeholder span {{ display: block; width: 44px; height: 44px; border-radius: 50%; border: 2px solid var(--cyan); margin: 0 auto 12px; box-shadow: 0 0 0 8px var(--cyan-soft); }}
    .muted {{ color: var(--muted); font-size: .88rem; }}
    @media (max-width: 820px) {{
      body {{ padding: 18px; place-items: start center; }}
      .topbar, .grid {{ grid-template-columns: 1fr; flex-direction: column; }}
      .context {{ width: 100%; }}
    }}
  </style>
</head>
<body>
  <main class="shell">
    <header class="topbar">
      <div>
        <p class="eyebrow">Upbyte Access</p>
        <h1>Temporary unlock</h1>
        <p>Enter the SMS code to allow this browser IP through Cloudflare.</p>
      </div>
      <div class="context">
        <span class="pulse"></span>
        <div>
          <strong>Cloudflare protected</strong>
          <small>{html.escape(ip)}</small>
        </div>
      </div>
    </header>

    <section class="grid">
      <article class="panel">
        <p class="eyebrow">Verification</p>
        <h2>Code entry</h2>
        {message_html}
        <form method="post" action="/verify">
          <label>
            <span>SMS code</span>
            <input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{{6}}" maxlength="6" placeholder="000000" autofocus />
          </label>
          <button type="submit">Unlock access</button>
        </form>
        <div class="details">
          <div class="row"><span>Your IP</span><strong><code>{html.escape(ip)}</code></strong></div>
          <div class="row"><span>Protected pages</span><strong>{page_list}</strong></div>
          <div class="row"><span>SMS format</span><strong><code>allow gitea {html.escape(ip)} 1h 123456</code></strong></div>
        </div>
      </article>

      <aside class="panel">
        <p class="eyebrow">Authenticator</p>
        <h2>Setup QR</h2>
        {qr_block}
      </aside>
    </section>
  </main>
</body>
</html>"""


def qr_data_uri(value: str) -> str:
    image = qrcode.make(value)
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def setup_link(base_url: str, token: str) -> str:
    return f"{base_url.rstrip('/')}/?setup_token={quote(token)}"
