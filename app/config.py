import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PageConfig:
    name: str
    cloudflare_list_name: str


@dataclass(frozen=True)
class UserConfig:
    name: str
    phone: str
    totp_secret: str


@dataclass(frozen=True)
class AppConfig:
    pages: dict[str, PageConfig]
    users_by_phone: dict[str, UserConfig]


def normalize_phone(phone: str) -> str:
    raw = phone.strip()
    digits = "".join(ch for ch in raw if ch.isdigit())
    if raw.startswith("+"):
        return f"+{digits}"
    if digits.startswith("00"):
        return f"+{digits[2:]}"
    if digits.startswith("49") and len(digits) > 10:
        return f"+{digits}"
    return digits


def load_config(path: str) -> AppConfig:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))

    pages: dict[str, PageConfig] = {}
    for name, item in raw.get("pages", {}).items():
        key = name.strip().lower()
        pages[key] = PageConfig(
            name=key,
            cloudflare_list_name=str(item["cloudflare_list_name"]).strip(),
        )

    users_by_phone: dict[str, UserConfig] = {}
    for item in raw.get("users", []):
        user = UserConfig(
            name=str(item["name"]).strip(),
            phone=normalize_phone(str(item["phone"])),
            totp_secret=str(item["totp_secret"]).replace(" ", "").strip(),
        )
        users_by_phone[user.phone] = user

    if not pages:
        raise ValueError("config must define at least one page")
    if not users_by_phone:
        raise ValueError("config must define at least one user")

    return AppConfig(pages=pages, users_by_phone=users_by_phone)
