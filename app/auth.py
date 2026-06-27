import pyotp

from app.config import UserConfig


def verify_totp(user: UserConfig, code: str) -> bool:
    return verify_totp_secret(user.totp_secret, code)


def verify_totp_secret(secret: str, code: str) -> bool:
    totp = pyotp.TOTP(secret)
    return bool(totp.verify(code, valid_window=1))
