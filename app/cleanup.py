import asyncio

from app.cloudflare import CloudflareClient
from app.config import load_config
from app.db import Database
from app.service import SmsAllowService
from app.settings import get_settings


async def main() -> None:
    settings = get_settings()
    service = SmsAllowService(
        config=load_config(settings.config_path),
        db=Database(settings.db_path),
        cloudflare=CloudflareClient(settings.cloudflare_api_token, settings.cloudflare_account_id),
        code_secret=settings.code_secret or settings.seven_webhook_secret,
        public_base_url=settings.public_base_url,
    )
    try:
        count = await service.cleanup_expired()
        print(f"revoked {count} expired grant(s)")
    finally:
        await service.cloudflare.close()


if __name__ == "__main__":
    asyncio.run(main())
