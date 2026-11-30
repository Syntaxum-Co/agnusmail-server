"""Authentication of the operator's reader (protocol v1 §9.5.1).

The reader proves it holds the operator key by signing a statement with the key's
signing subkey; there is no account, wallet or cookie. The statement binds the service
and a single-use nonce, so a signature works once, for this service only:

    Agnusmail role mailboxes
    Service: <siwe_domain>
    Key: <operator key fingerprint>
    Nonce: <nonce from POST /v1/roles/challenge>

A verified signature yields an opaque bearer token valid for ``TOKEN_TTL_SECONDS``.
Redis keeps only the token's SHA-256 (as for sessions), never the token itself.
"""

import hashlib
import secrets
from typing import Any

from agnusmail.core.constants import SESSION_KEY_PREFIX

TOKEN_TTL_SECONDS = 900
TOKEN_PREFIX = SESSION_KEY_PREFIX + "v1:role-reader:"
MAX_TOKEN_LENGTH = 128


def statement(service: str, fingerprint: str, nonce: str) -> bytes:
    return "\n".join(
        [
            "Agnusmail role mailboxes",
            f"Service: {service}",
            f"Key: {fingerprint}",
            f"Nonce: {nonce}",
        ]
    ).encode("utf-8")


class ReaderTokenStore:
    def __init__(self, client: Any) -> None:
        self._client = client

    @staticmethod
    def _key(token: str) -> str:
        return TOKEN_PREFIX + hashlib.sha256(token.encode("utf-8")).hexdigest()

    async def create(self, fingerprint: str) -> str:
        token = secrets.token_urlsafe(32)
        await self._client.set(self._key(token), fingerprint, ex=TOKEN_TTL_SECONDS)
        return token

    async def get(self, token: str) -> str | None:
        if not token or len(token) > MAX_TOKEN_LENGTH:
            return None
        value = await self._client.get(self._key(token))
        if value is None:
            return None
        return value if isinstance(value, str) else bytes(value).decode("utf-8")
