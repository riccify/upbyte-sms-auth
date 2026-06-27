from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    config_path: str = Field("config.json", alias="SMS_ALLOW_CONFIG")
    db_path: str = Field("data/sms_allow.sqlite3", alias="SMS_ALLOW_DB")

    cloudflare_api_token: str = Field("", alias="CLOUDFLARE_API_TOKEN")
    cloudflare_account_id: str = Field("", alias="CLOUDFLARE_ACCOUNT_ID")

    seven_webhook_secret: str = Field("", alias="SEVEN_WEBHOOK_SECRET")
    seven_api_key: str = Field("", alias="SEVEN_API_KEY")
    seven_reply_from: str = Field("", alias="SEVEN_REPLY_FROM")

    max_body_bytes: int = Field(64_000, alias="SMS_ALLOW_MAX_BODY_BYTES")
    code_secret: str = Field("", alias="SMS_ALLOW_CODE_SECRET")
    admin_secret: str = Field("", alias="SMS_ALLOW_ADMIN_SECRET")
    public_base_url: str = Field("https://allow.upbyte.de", alias="SMS_ALLOW_PUBLIC_BASE_URL")
    totp_setup_token: str = Field("", alias="SMS_ALLOW_TOTP_SETUP_TOKEN")


@lru_cache
def get_settings() -> Settings:
    return Settings()
