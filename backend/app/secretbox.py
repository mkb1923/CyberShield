"""Encryption of secrets at rest (TOTP seeds, OIDC client secrets).

Uses Fernet (AES-128-CBC + HMAC-SHA256) from the ``cryptography`` package.
The key is read from ``CS_DATA_KEY`` or the file named by ``CS_DATA_KEY_FILE``
(default ``/keys/data_key``, created by the Compose ``keys`` service). The key
never enters the database, logs or API responses. Without a key, features that
need it fail closed with HTTP 503.
"""

import os
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException


@lru_cache(maxsize=1)
def _box():
    key = os.getenv("CS_DATA_KEY")
    if not key:
        path = Path(os.getenv("CS_DATA_KEY_FILE", "/keys/data_key"))
        if path.is_file():
            key = path.read_text().strip()
    if not key:
        return None
    return Fernet(key.encode())


def available():
    return _box() is not None


def seal(text: str) -> str:
    box = _box()
    if not box:
        raise HTTPException(503, "Veri şifreleme anahtarı yapılandırılmamış")
    return box.encrypt(text.encode()).decode()


def open_(token: str) -> str:
    box = _box()
    if not box:
        raise HTTPException(503, "Veri şifreleme anahtarı yapılandırılmamış")
    try:
        return box.decrypt(token.encode()).decode()
    except InvalidToken:
        raise HTTPException(500, "Şifreli değer çözülemedi")
