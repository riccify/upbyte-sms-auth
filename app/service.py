import hashlib
import hmac
import secrets
from datetime import timedelta, timezone

from app.auth import verify_totp_secret
from app.cloudflare import CloudflareClient
from app.commands import parse_allow_command
from app.config import AppConfig
from app.db import Database, parse_iso, utcnow


class SmsAllowService:
    def __init__(
        self,
        config: AppConfig,
        db: Database,
        cloudflare: CloudflareClient | None = None,
        *,
        code_secret: str,
        public_base_url: str,
        cloudflare_factory=CloudflareClient,
    ) -> None:
        self.config = config
        self.db = db
        self.cloudflare = cloudflare
        self.code_secret = code_secret
        self.public_base_url = public_base_url.rstrip("/")
        self.cloudflare_factory = cloudflare_factory

    async def handle_sms(self, *, phone: str, text: str) -> str:
        sender = self.db.get_sender_by_phone(phone)
        if not sender:
            raise ValueError("unknown sender")

        command = parse_allow_command(text)
        if not verify_totp_secret(sender["totp_secret"], command.totp_code):
            raise ValueError("invalid 2FA code")

        account = self.db.get_cloudflare_account(command.account)
        if not account:
            allowed = ", ".join(row["slug"] for row in self.db.list_cloudflare_accounts())
            raise ValueError(f"unknown Cloudflare account, use one of: {allowed}")

        access_expires_at = utcnow() + command.duration
        code_expires_at = utcnow() + timedelta(minutes=10)
        code = generate_code()
        self.db.create_pending_code(
            page=command.account,
            ip=command.ip,
            code_hash=self.hash_code(code),
            requester_phone=phone,
            requester_name=sender["name"],
            access_expires_at=access_expires_at,
            code_expires_at=code_expires_at,
        )

        return (
            f"Code: {code}. Enter it at {self.public_base_url}/ "
            f"within 10 minutes to allow {command.ip} for {command.account}."
        )

    async def verify_browser_code(self, *, code: str, browser_ip: str) -> tuple[bool, str, str | None]:
        normalized_code = "".join(ch for ch in code.strip() if ch.isdigit())
        if len(normalized_code) != 6:
            return False, "Code must have 6 digits.", None

        pending = self.db.get_active_pending_code(self.hash_code(normalized_code))
        if not pending:
            return False, "Code is invalid or expired.", None

        if pending["ip"] != browser_ip:
            return (
                False,
                f"This code is for IP {pending['ip']}, but this browser uses {browser_ip}.",
                None,
            )

        account = self.db.get_cloudflare_account(pending["page"])
        if not account:
            return False, "Cloudflare account is no longer configured.", None

        access_expires_at = parse_iso(pending["access_expires_at"])
        client = self.cloudflare_factory(account["api_token"], account["account_id"])
        try:
            item_id = await client.add_ip(
                list_name=account["list_name"],
                ip=pending["ip"],
                comment=build_comment(
                    requester_name=pending["requester_name"],
                    account=pending["page"],
                    duration=access_expires_at - utcnow(),
                ),
            )
        finally:
            await client.close()

        self.db.upsert_grant(
            page=pending["page"],
            account_slug=pending["page"],
            ip=pending["ip"],
            list_name=account["list_name"],
            list_item_id=item_id,
            requester_phone=pending["requester_phone"],
            requester_name=pending["requester_name"],
            expires_at=access_expires_at,
        )

        self.db.mark_pending_used(int(pending["id"]))
        next_url = next_url_for_account(self.db, pending["page"])
        expires = access_expires_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        return True, f"Access granted until {expires}.", next_url

    async def cleanup_expired(self) -> int:
        count = 0
        for grant in self.db.expired_active_grants():
            grant_id = int(grant["id"])
            if not self.db.has_active_grant_for_ip(
                list_name=grant["list_name"],
                ip=grant["ip"],
                account_slug=grant["account_slug"] or grant["page"],
                exclude_grant_id=grant_id,
            ):
                account = self.db.get_cloudflare_account(grant["account_slug"] or grant["page"])
                if account:
                    client = self.cloudflare_factory(account["api_token"], account["account_id"])
                    try:
                        await client.remove_ip(
                            list_name=grant["list_name"],
                            ip=grant["ip"],
                            list_item_id=grant["list_item_id"],
                        )
                    finally:
                        await client.close()
            self.db.mark_revoked(grant_id)
            count += 1
        return count

    def hash_code(self, code: str) -> str:
        secret = self.code_secret or "development-code-secret"
        return hmac.new(secret.encode(), code.encode(), hashlib.sha256).hexdigest()


def build_comment(*, requester_name: str, account: str, duration: timedelta) -> str:
    seconds = int(duration.total_seconds())
    return f"sms-allow account={account} user={requester_name} duration_seconds={seconds}"


def generate_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def next_url_for_account(db: Database, account_slug: str) -> str:
    for host in db.list_protected_hosts():
        if host["account_slug"] == account_slug and int(host["enabled"]):
            return f"https://{host['hostname']}/"
    return "https://allow.upbyte.de/"
