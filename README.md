# Upbyte SMS Auth

Small FastAPI service for temporary Cloudflare IP allowlisting via inbound seven.io SMS webhooks
and a browser confirmation page at `allow.upbyte.de`.

SMS format:

```text
allow <cf-account> <ip> <time> <2fa>
```

Examples:

```text
allow upbyte 123.123.123.123 1d 123456
allow grundboden 123.123.123.123 1h 123456
```

Supported time values:

- `1h`
- `1d`
- `1w`
- `1m` (30 days)

## Model

The SMS command does not immediately allow the IP. It creates a short-lived 6 digit browser code,
sends that code back by SMS, and stores the pending request in SQLite. The browser at the requested
IP must enter the code on `allow.upbyte.de`; only then does the service add the IP to Cloudflare.

The admin area at `/admin` owns the runtime configuration. On first open it asks for an admin
password. After login you can add Cloudflare accounts, protected hostnames and SMS sender numbers.
Each sender gets a private authenticator QR setup link.

Each Cloudflare account uses one account-level IP list, for example `allow_upbyte`. A periodic
cleanup command removes expired grants from Cloudflare, but keeps a shared IP in the list while
another grant for the same account/IP is still active.

Expected Cloudflare WAF model:

```text
gitea.upbyte.de  -> allow only IPs in allow_upbyte
app.dev.grundboden.de -> allow only IPs in allow_grundboden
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
SMS_ALLOW_CODE_SECRET=...
SMS_ALLOW_ADMIN_SECRET=...
SMS_ALLOW_PUBLIC_BASE_URL=https://allow.upbyte.de
```

`SEVEN_WEBHOOK_SECRET`, `SEVEN_API_KEY`, and `SEVEN_REPLY_FROM` are optional for local development.
In production, set `SEVEN_WEBHOOK_SECRET` and configure seven.io to sign webhooks.

`SMS_ALLOW_CODE_SECRET` signs the temporary browser codes before storing them. If omitted, the
service falls back to `SEVEN_WEBHOOK_SECRET`. `SMS_ALLOW_ADMIN_SECRET` signs the admin session
cookie.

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
