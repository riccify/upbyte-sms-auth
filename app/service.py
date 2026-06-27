import hashlib
import hmac
import secrets
from datetime import timedelta, timezone

from app.auth import verify_totp
from app.cloudflare import CloudflareClient
from app.commands import parse_allow_command
from app.config import AppConfig, UserConfig
from app.db import Database, parse_iso, utcnow


class SmsAllowService:
    def __init__(
        self,
        config: AppConfig,
        db: Database,
        cloudflare: CloudflareClient,
        *,
        code_secret: str,
        public_base_url: str,
    ) -> None:
        self.config = config
        self.db = db
        self.cloudflare = cloudflare
        self.code_secret = code_secret
        self.public_base_url = public_base_url.rstrip("/")

    async def handle_sms(self, *, phone: str, text: str) -> str:
        user = self.config.users_by_phone.get(phone)
        if not user:
            raise ValueError("unknown sender")

        command = parse_allow_command(text)
        if not verify_totp(user, command.totp_code):
            raise ValueError("invalid 2FA code")

        self.resolve_pages(command.page)
        access_expires_at = utcnow() + command.duration
        code_expires_at = utcnow() + timedelta(minutes=10)
        code = generate_code()
        self.db.create_pending_code(
            page=command.page,
            ip=command.ip,
            code_hash=self.hash_code(code),
            requester_phone=phone,
            requester_name=user.name,
            access_expires_at=access_expires_at,
            code_expires_at=code_expires_at,
        )

        return (
            f"Code: {code}. Enter it at {self.public_base_url}/ "
            f"within 10 minutes to allow {command.ip} for {command.page}."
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

        pages = self.resolve_pages(pending["page"])
        access_expires_at = parse_iso(pending["access_expires_at"])
        for page in pages:
            list_name = self.config.pages[page].cloudflare_list_name
            item_id = await self.cloudflare.add_ip(
                list_name=list_name,
                ip=pending["ip"],
                comment=build_comment(
                    user=UserConfig(
                        name=pending["requester_name"],
                        phone=pending["requester_phone"],
                        totp_secret="",
                    ),
                    page=page,
                    duration=access_expires_at - utcnow(),
                ),
            )
            self.db.upsert_grant(
                page=page,
                ip=pending["ip"],
                list_name=list_name,
                list_item_id=item_id,
                requester_phone=pending["requester_phone"],
                requester_name=pending["requester_name"],
                expires_at=access_expires_at,
            )

        self.db.mark_pending_used(int(pending["id"]))
        next_url = next_url_for_page(pending["page"])
        expires = access_expires_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        return True, f"Access granted until {expires}.", next_url

    def resolve_pages(self, requested: str) -> list[str]:
        if requested == "all":
            return sorted(self.config.pages)
        if requested not in self.config.pages:
            allowed = ", ".join(sorted([*self.config.pages, "all"]))
            raise ValueError(f"unknown page, use one of: {allowed}")
        return [requested]

    async def cleanup_expired(self) -> int:
        count = 0
        for grant in self.db.expired_active_grants():
            grant_id = int(grant["id"])
            if not self.db.has_active_grant_for_ip(
                list_name=grant["list_name"],
                ip=grant["ip"],
                exclude_grant_id=grant_id,
            ):
                await self.cloudflare.remove_ip(
                    list_name=grant["list_name"],
                    ip=grant["ip"],
                    list_item_id=grant["list_item_id"],
                )
            self.db.mark_revoked(grant_id)
            count += 1
        return count

    def hash_code(self, code: str) -> str:
        secret = self.code_secret or "development-code-secret"
        return hmac.new(secret.encode(), code.encode(), hashlib.sha256).hexdigest()


def build_comment(*, user: UserConfig, page: str, duration: timedelta) -> str:
    seconds = int(duration.total_seconds())
    return f"sms-allow page={page} user={user.name} duration_seconds={seconds}"


def generate_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def next_url_for_page(page: str) -> str:
    hosts = {
        "gitea": "https://gitea.upbyte.de/",
        "srvup": "https://srvup.upbyte.de/",
        "kuma": "https://kuma.upbyte.de/",
        "uptime": "https://uptime.upbyte.de/",
    }
    return hosts.get(page, "https://gitea.upbyte.de/")
