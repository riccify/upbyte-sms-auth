from datetime import timedelta

import pytest

from app.commands import parse_allow_command


def test_parse_allow_command() -> None:
    command = parse_allow_command("allow upbyte 123.123.123.123 1d 123456")

    assert command.account == "upbyte"
    assert command.ip == "123.123.123.123"
    assert command.duration == timedelta(days=1)
    assert command.totp_code == "123456"


@pytest.mark.parametrize("time_value", ["2h", "1y", "10d", "soon"])
def test_rejects_unknown_time(time_value: str) -> None:
    with pytest.raises(ValueError, match="time must be"):
        parse_allow_command(f"allow upbyte 123.123.123.123 {time_value} 123456")


def test_rejects_invalid_ip() -> None:
    with pytest.raises(ValueError, match="invalid IP"):
        parse_allow_command("allow upbyte no-ip 1d 123456")


def test_rejects_invalid_shape() -> None:
    with pytest.raises(ValueError, match="expected"):
        parse_allow_command("please allow gitea")
