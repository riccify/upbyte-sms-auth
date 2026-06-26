import pyotp

from app.config import UserConfig


def verify_totp(user: UserConfig, code: str) -> bool:
    totp = pyotp.TOTP(user.totp_secret)
    return bool(totp.verify(code, valid_window=1))
