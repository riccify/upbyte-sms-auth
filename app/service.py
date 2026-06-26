from datetime import timedelta

from app.auth import verify_totp
from app.cloudflare import CloudflareClient
from app.commands import parse_allow_command
from app.config import AppConfig, UserConfig
from app.db import Database, utcnow


class SmsAllowService:
    def __init__(self, config: AppConfig, db: Database, cloudflare: CloudflareClient) -> None:
        self.config = config
        self.db = db
        self.cloudflare = cloudflare

    async def handle_sms(self, *, phone: str, text: str) -> str:
        user = self.config.users_by_phone.get(phone)
        if not user:
            raise ValueError("unknown sender")

        command = parse_allow_command(text)
        if not verify_totp(user, command.totp_code):
            raise ValueError("invalid 2FA code")

        pages = self.resolve_pages(command.page)
        expires_at = utcnow() + command.duration
        for page in pages:
            list_name = self.config.pages[page].cloudflare_list_name
            comment = build_comment(user=user, page=page, duration=command.duration)
            item_id = await self.cloudflare.add_ip(
                list_name=list_name,
                ip=command.ip,
                comment=comment,
            )
            self.db.upsert_grant(
                page=page,
                ip=command.ip,
                list_name=list_name,
                list_item_id=item_id,
                requester_phone=phone,
                requester_name=user.name,
                expires_at=expires_at,
            )

        page_label = command.page if len(pages) != len(self.config.pages) else "all"
        return f"OK: {command.ip} allowed for {page_label} until {expires_at:%Y-%m-%d %H:%M UTC}"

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
            await self.cloudflare.remove_ip(
                list_name=grant["list_name"],
                ip=grant["ip"],
                list_item_id=grant["list_item_id"],
            )
            self.db.mark_revoked(int(grant["id"]))
            count += 1
        return count


def build_comment(*, user: UserConfig, page: str, duration: timedelta) -> str:
    seconds = int(duration.total_seconds())
    return f"sms-allow page={page} user={user.name} duration_seconds={seconds}"
