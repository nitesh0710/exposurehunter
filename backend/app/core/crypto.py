"""Encryption at rest, evidence fingerprints and redaction.

Discovered secret values are never stored. Callers pass the raw value to `fingerprint()` and
`redact()` and keep only their outputs; the raw value is then dropped.
"""
import hashlib
import hmac
import json

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.types import Text, TypeDecorator

from app.core.config import get_settings


def _fernet() -> Fernet:
    return Fernet(get_settings().encryption_key.encode())


def encrypt(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        return "[unreadable: encryption key changed]"


class EncryptedText(TypeDecorator):
    """A Text column that is Fernet-encrypted in the database and plaintext in Python."""

    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return None if value is None else encrypt(value)

    def process_result_value(self, value, dialect):
        return None if value is None else decrypt(value)


class EncryptedJSON(TypeDecorator):
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return None if value is None else encrypt(json.dumps(value, default=str))

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        raw = decrypt(value)
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {"error": raw}


def fingerprint(value: str, namespace: str = "evidence") -> str:
    """Keyed HMAC-SHA256 so identical secrets can be correlated without being stored or guessable."""
    key = hmac.new(get_settings().secret_key.encode(), namespace.encode(), hashlib.sha256).digest()
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


def redact(value: str, keep: int = 4) -> str:
    """Keep at most `keep` leading characters (never more than a quarter of the value)."""
    keep = max(0, min(keep, len(value) // 4))
    return value[:keep] + "*" * max(8, len(value) - keep)


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()
