from datetime import timedelta
import re

import pyotp
import pytest

import app.admin
from app.config import AppConfig, PageConfig, UserConfig
from app.db import Database, utcnow
from app.admin import format_datetime, manual_allow_ip, revoke_grant
from app.service import SmsAllowService


class FakeCloudflare:
    last = None

    def __init__(self, api_token: str = "", account_id: str = "") -> None:
        self.api_token = api_token
        self.account_id = account_id
        self.added: list[tuple[str, str, str]] = []
        self.removed: list[tuple[str, str, str | None]] = []
        FakeCloudflare.last = self

    async def add_ip(self, *, list_name: str, ip: str, comment: str) -> str:
        self.added.append((list_name, ip, comment))
        return f"{list_name}:{ip}"

    async def remove_ip(self, *, list_name: str, ip: str, list_item_id: str | None = None) -> None:
        self.removed.append((list_name, ip, list_item_id))

    async def close(self) -> None:
        return None


def make_service(tmp_path, cloudflare: FakeCloudflare | None = None) -> SmsAllowService:
    user = UserConfig(
        name="Rick",
        phone="+491700000000",
        totp_secret=pyotp.random_base32(),
    )
    config = AppConfig(
        pages={
            "gitea": PageConfig(name="gitea", cloudflare_list_name="allow_upbyte"),
            "srvup": PageConfig(name="srvup", cloudflare_list_name="allow_upbyte"),
        },
        users_by_phone={user.phone: user},
    )
    db = Database(str(tmp_path / "sms_allow.sqlite3"))
    db.upsert_cloudflare_account(
        slug="upbyte",
        name="Upbyte",
        account_id="account-id",
        api_token="token",
        list_name="allow_upbyte",
    )
    db.add_sender(
        name=user.name,
        phone=user.phone,
        totp_secret=user.totp_secret,
        setup_token="setup-token",
    )
    fake = cloudflare or FakeCloudflare()

    def factory(api_token: str, account_id: str) -> FakeCloudflare:
        return fake

    return SmsAllowService(
        config=config,
        db=db,
        code_secret="test-secret",
        public_base_url="https://allow.upbyte.de",
        cloudflare_factory=factory,
    )


@pytest.mark.anyio
async def test_sms_creates_browser_code_before_cloudflare_allow(tmp_path) -> None:
    fake_cloudflare = FakeCloudflare()
    service = make_service(tmp_path, fake_cloudflare)
    user = next(iter(service.config.users_by_phone.values()))
    totp_code = pyotp.TOTP(user.totp_secret).now()

    reply = await service.handle_sms(
        phone=user.phone,
        text=f"allow upbyte 198.51.100.10 1h {totp_code}",
    )

    code = re.search(r"\b(\d{6})\b", reply)
    assert code
    assert fake_cloudflare.added == []

    ok, message = await service.verify_browser_code(
        code=code.group(1),
        browser_ip="198.51.100.10",
    )

    assert ok is True
    assert "allowlisted" in message
    assert fake_cloudflare.added[0][0:2] == ("allow_upbyte", "198.51.100.10")


@pytest.mark.anyio
async def test_browser_code_is_bound_to_requested_ip(tmp_path) -> None:
    service = make_service(tmp_path)
    user = next(iter(service.config.users_by_phone.values()))
    totp_code = pyotp.TOTP(user.totp_secret).now()

    reply = await service.handle_sms(
        phone=user.phone,
        text=f"allow upbyte 198.51.100.10 1h {totp_code}",
    )
    code = re.search(r"\b(\d{6})\b", reply)
    assert code

    ok, message = await service.verify_browser_code(
        code=code.group(1),
        browser_ip="203.0.113.9",
    )

    assert ok is False
    assert "198.51.100.10" in message


@pytest.mark.anyio
async def test_cleanup_keeps_shared_list_ip_while_another_page_is_active(tmp_path) -> None:
    fake_cloudflare = FakeCloudflare()
    service = make_service(tmp_path, fake_cloudflare)
    user = next(iter(service.config.users_by_phone.values()))

    service.db.upsert_grant(
        page="gitea",
        account_slug="upbyte",
        ip="198.51.100.10",
        list_name="allow_upbyte",
        list_item_id="shared-item",
        requester_phone=user.phone,
        requester_name=user.name,
        expires_at=utcnow() - timedelta(minutes=1),
    )
    service.db.upsert_grant(
        page="srvup",
        account_slug="upbyte",
        ip="198.51.100.10",
        list_name="allow_upbyte",
        list_item_id="shared-item",
        requester_phone=user.phone,
        requester_name=user.name,
        expires_at=utcnow() + timedelta(hours=1),
    )

    count = await service.cleanup_expired()

    assert count == 1
    assert fake_cloudflare.removed == []


@pytest.mark.anyio
async def test_admin_revoke_removes_active_grant(tmp_path, monkeypatch) -> None:
    service = make_service(tmp_path)
    fake_cloudflare = FakeCloudflare()
    monkeypatch.setattr(app.admin, "CloudflareClient", lambda token, account_id: fake_cloudflare)
    user = next(iter(service.config.users_by_phone.values()))
    service.db.upsert_grant(
        page="upbyte",
        account_slug="upbyte",
        ip="198.51.100.10",
        list_name="allow_upbyte",
        list_item_id="item-id",
        requester_phone=user.phone,
        requester_name=user.name,
        expires_at=utcnow() + timedelta(hours=1),
    )
    grant = service.db.active_grants()[0]

    message = await revoke_grant(service.db, int(grant["id"]))

    assert "198.51.100.10" in message
    assert service.db.active_grants() == []
    assert fake_cloudflare.removed == [("allow_upbyte", "198.51.100.10", "item-id")]


@pytest.mark.anyio
async def test_admin_manual_allow_adds_active_grant(tmp_path, monkeypatch) -> None:
    service = make_service(tmp_path)
    fake_cloudflare = FakeCloudflare()
    monkeypatch.setattr(app.admin, "CloudflareClient", lambda token, account_id: fake_cloudflare)

    message = await manual_allow_ip(
        service.db,
        {"account_slug": "upbyte", "ip": "198.51.100.10", "time": "1h"},
    )

    active_grants = service.db.active_grants()
    assert "198.51.100.10" in message
    assert active_grants[0]["ip"] == "198.51.100.10"
    assert active_grants[0]["requester_name"] == "Admin"
    assert fake_cloudflare.added == [
        ("allow_upbyte", "198.51.100.10", "manual admin allow for upbyte")
    ]


def test_format_datetime_uses_german_display() -> None:
    assert format_datetime("2026-07-01T12:34:00+00:00") == "01.07.2026 14:34 Uhr"
