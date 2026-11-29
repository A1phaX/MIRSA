"""Two-step sign-in codes (TOTP, RFC 6238) using only the standard library.
Works with Google Authenticator, Microsoft Authenticator, Authy, 1Password and similar apps."""
import base64
import hashlib
import hmac
import secrets
import struct
import time


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _code(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return str(value).zfill(6)


def verify(secret: str, code: str, at: float | None = None, window: int = 1) -> bool:
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == 6):
        return False
    counter = int((at if at is not None else time.time()) // 30)
    return any(hmac.compare_digest(_code(secret, counter + d), code) for d in range(-window, window + 1))


def uri(secret: str, account: str, issuer: str = "MIRSA Cyber") -> str:
    from urllib.parse import quote
    return "otpauth://totp/" + quote(issuer + ":" + account) + "?secret=" + secret + "&issuer=" + quote(issuer) + "&digits=6&period=30"
