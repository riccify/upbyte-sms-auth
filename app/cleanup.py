import asyncio

from app.config import load_config
from app.db import Database
from app.service import SmsAllowService
from app.settings import get_settings


async def main() -> None:
    settings = get_settings()
    service = SmsAllowService(
        config=load_config(settings.config_path),
        db=Database(settings.db_path),
        code_secret=settings.code_secret or settings.seven_webhook_secret,
        public_base_url=settings.public_base_url,
    )
    count = await service.cleanup_expired()
    print(f"revoked {count} expired grant(s)")


if __name__ == "__main__":
    asyncio.run(main())
