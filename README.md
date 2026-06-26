# Upbyte SMS Auth

Small FastAPI service for temporary Cloudflare IP allowlisting via inbound seven.io SMS webhooks.

SMS format:

```text
allow <page> <ip> <time> <2fa>
```

Examples:

```text
allow gitea 123.123.123.123 1d 123456
allow kuma 123.123.123.123 1h 123456
allow all 123.123.123.123 1w 123456
```

Supported time values:

- `1h`
- `1d`
- `1w`
- `1m` (30 days)

## Model

Each protected page has its own Cloudflare IP list. The service adds the requested IP to the page list and stores the expiry in SQLite. A periodic cleanup command removes expired grants from Cloudflare.

Expected Cloudflare WAF model:

```text
gitea.upbyte.de  -> allow only IPs in upbyte_allow_gitea
kuma.upbyte.de   -> allow only IPs in upbyte_allow_kuma
uptime.upbyte.de -> allow only IPs in upbyte_allow_uptime
srvup.upbyte.de  -> allow only IPs in upbyte_allow_srvup
```

## Config

Copy `config.example.json` to `/data/config.json` on the server and fill in the real TOTP secrets.

Environment variables:

```text
SMS_ALLOW_CONFIG=/data/config.json
SMS_ALLOW_DB=/data/sms_allow.sqlite3
CLOUDFLARE_API_TOKEN=...
CLOUDFLARE_ACCOUNT_ID=...
SEVEN_WEBHOOK_SECRET=...
SEVEN_API_KEY=...
SEVEN_REPLY_FROM=...
```

`SEVEN_WEBHOOK_SECRET`, `SEVEN_API_KEY`, and `SEVEN_REPLY_FROM` are optional for local development. In production, set `SEVEN_WEBHOOK_SECRET` and configure seven.io to sign webhooks.

## Run Locally

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
$env:SMS_ALLOW_CONFIG="config.example.json"
$env:SMS_ALLOW_DB="data/sms_allow.sqlite3"
.venv\Scripts\python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8080
```

## Docker Compose

```bash
docker compose up -d --build
```

Mount a production `config.json` and `.env` under `/opt/stacks/sms-allow`.

## Cleanup

Run periodically, for example every 5 minutes:

```bash
python -m app.cleanup
```

In Docker:

```bash
docker compose exec sms-allow python -m app.cleanup
```
