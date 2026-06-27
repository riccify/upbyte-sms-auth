import ipaddress
import re
from dataclasses import dataclass
from datetime import timedelta


TIME_VALUES = {
    "1h": timedelta(hours=1),
    "1d": timedelta(days=1),
    "1w": timedelta(weeks=1),
    "1m": timedelta(days=30),
}


@dataclass(frozen=True)
class AllowCommand:
    account: str
    ip: str
    duration: timedelta
    totp_code: str


def parse_allow_command(text: str) -> AllowCommand:
    parts = re.split(r"\s+", text.strip())
    if len(parts) != 5 or parts[0].lower() != "allow":
        raise ValueError("expected: allow <cf account> <ip> <time> <2fa>")

    account = parts[1].lower()
    try:
        ip = str(ipaddress.ip_address(parts[2]))
    except ValueError as exc:
        raise ValueError("invalid IP address") from exc

    time_value = parts[3].lower()
    if time_value not in TIME_VALUES:
        raise ValueError("time must be one of: 1h, 1d, 1w, 1m")

    code = parts[4].strip()
    if not re.fullmatch(r"\d{4,8}", code):
        raise ValueError("2FA code must be 4 to 8 digits")

    return AllowCommand(account=account, ip=ip, duration=TIME_VALUES[time_value], totp_code=code)
