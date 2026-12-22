"""Token encryption at rest and sealed cookies (AES-256-GCM, keys derived with HKDF from SESSION_SECRET).

SESSION_SECRET_FILE may hold two lines during rotation: the new secret first, the old one second.
New data is sealed with the first; data sealed with either opens."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _key(secret: str, purpose: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"suite-auth/1", info=purpose.encode()).derive(secret.encode())


class Sealer:
    def __init__(self, secret_text: str, purpose: str) -> None:
        secrets = [s.strip() for s in secret_text.splitlines() if s.strip()]
        if not secrets or any(len(s) < 32 for s in secrets):
            raise ValueError("SESSION_SECRET_FILE must hold one or two secrets of at least 32 characters")
        self.keys = [AESGCM(_key(s, purpose)) for s in secrets]
        self.aad = purpose.encode()

    def seal(self, value: Any) -> str:
        nonce = os.urandom(12)
        raw = self.keys[0].encrypt(nonce, json.dumps(value, separators=(",", ":")).encode(), self.aad)
        return base64.urlsafe_b64encode(nonce + raw).decode().rstrip("=")

    def open(self, token: str) -> Any | None:
        try:
            blob = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
        except ValueError:
            return None
        for key in self.keys:
            try:
                return json.loads(key.decrypt(blob[:12], blob[12:], self.aad))
            except Exception:  # noqa: BLE001,S112 - try the next key
                continue
        return None


def hash_id(value: str) -> str:
    """Session ids are stored hashed, so a database leak does not reveal live cookies."""
    return hashlib.sha256(value.encode()).hexdigest()
