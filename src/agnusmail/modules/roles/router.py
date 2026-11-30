"""Reader API of the operator role mailboxes (/v1/roles, protocol v1 §9.5.1).

For the operator's reader only (``reader.py``): it fetches ciphertext and opens it on
its own machine. The server serves metadata and ciphertext, never anything in clear.

- ``POST /roles/challenge`` → a single-use nonce (public, rate-limited per IP).
- ``POST /roles/token`` → a bearer token, for a signature by a registered operator key.
- ``GET /roles/messages`` → metadata, oldest first (``pending``: not acknowledged yet).
- ``GET /roles/messages/{id}`` → the same plus ``pkesk`` and ``body`` (base64).
- ``POST /roles/messages/{id}/ack`` → records that the reader handled it (idempotent).
"""

import base64
import binascii
import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from agnusmail.core.exceptions import (
    NotAuthenticatedError,
    RateLimitedError,
    ResourceNotFoundError,
)
from agnusmail.core.logging import get_logger
from agnusmail.core.schemas import UtcDatetime
from agnusmail.infrastructure.database.transaction import run_in_transaction
from agnusmail.infrastructure.openpgp import SignatureInvalidError, verify_detached
from agnusmail.modules.authentication.dependencies import DbSessionFactory, client_ip
from agnusmail.modules.roles.models import RoleKey, RoleMessage
from agnusmail.modules.roles.reader import TOKEN_TTL_SECONDS, ReaderTokenStore, statement
from agnusmail.modules.roles.rules import ROLE_MAILBOXES

log = get_logger(__name__)
router = APIRouter(prefix="/roles", tags=["roles"])

CHALLENGES_PER_IP_PER_HOUR = 60
TOKENS_PER_IP_PER_HOUR = 30
MAX_SIGNATURE_BYTES = 1024


class ChallengeOut(BaseModel):
    nonce: str


class TokenIn(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    key_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    nonce: str = Field(pattern=r"^[0-9a-f]{32}$")
    signature: str = Field(min_length=4, max_length=2 * MAX_SIGNATURE_BYTES)  # base64


class TokenOut(BaseModel):
    token: str
    expires_in: int


class RoleMessageOut(BaseModel):
    id: uuid.UUID
    mailbox: str
    key_fingerprint: str
    size: int
    spam: bool
    received_at: UtcDatetime
    retain_until: UtcDatetime
    acknowledged_at: UtcDatetime | None


class RoleMessageList(BaseModel):
    items: list[RoleMessageOut]


class RoleMessageFull(RoleMessageOut):
    pkesk: str
    body: str


def _store(request: Request) -> ReaderTokenStore:
    store: ReaderTokenStore = request.app.state.role_reader_store
    return store


async def _per_ip(request: Request, name: str, limit: int) -> None:
    try:
        allowed = await request.app.state.rate_limiter.check(
            f"roles:{name}:{client_ip(request)}", limit, 3600
        )
    except Exception:
        request.app.state.rate_limit_failures.report()
        return
    if not allowed:
        raise RateLimitedError()


async def reader_key(request: Request) -> str:
    """The operator key fingerprint behind the bearer token; 401 otherwise."""
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise NotAuthenticatedError()
    fingerprint = await _store(request).get(token.strip())
    if fingerprint is None:
        raise NotAuthenticatedError()
    return fingerprint


ReaderKey = Annotated[str, Depends(reader_key)]


def _out(row: RoleMessage) -> RoleMessageOut:
    return RoleMessageOut(
        id=row.id,
        mailbox=row.mailbox,
        key_fingerprint=row.key_fingerprint,
        size=row.size,
        spam=row.spam,
        received_at=row.received_at,
        retain_until=row.retain_until,
        acknowledged_at=row.acknowledged_at,
    )


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


@router.post("/challenge")
async def challenge(request: Request) -> ChallengeOut:
    await _per_ip(request, "challenge", CHALLENGES_PER_IP_PER_HOUR)
    return ChallengeOut(nonce=await request.app.state.nonce_store.create())


@router.post("/token")
async def token(request: Request, payload: TokenIn, db: DbSessionFactory) -> TokenOut:
    await _per_ip(request, "token", TOKENS_PER_IP_PER_HOUR)
    if not await request.app.state.nonce_store.consume(payload.nonce):
        raise NotAuthenticatedError()  # unknown, expired or already used
    try:
        signature = base64.b64decode(payload.signature, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise NotAuthenticatedError() from exc
    material = await run_in_transaction(
        db,
        lambda s: s.scalar(
            select(RoleKey.material).where(RoleKey.fingerprint == payload.key_fingerprint)
        ),
    )
    if material is None or len(signature) > MAX_SIGNATURE_BYTES:
        raise NotAuthenticatedError()
    service = request.app.state.settings.siwe_domain
    signed = statement(service, payload.key_fingerprint, payload.nonce)
    try:  # a CPU-bound public-key check, off the event loop
        await run_in_threadpool(verify_detached, material, signed, signature)
    except SignatureInvalidError as exc:
        raise NotAuthenticatedError() from exc
    log.info("role_reader_authenticated", role_key_fingerprint=payload.key_fingerprint)
    issued = await _store(request).create(payload.key_fingerprint)
    return TokenOut(token=issued, expires_in=TOKEN_TTL_SECONDS)


@router.get("/messages")
async def list_messages(
    _key: ReaderKey,
    db: DbSessionFactory,
    pending: bool = True,
    mailbox: Annotated[str | None, Query(max_length=16)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
) -> RoleMessageList:
    if mailbox is not None and mailbox not in ROLE_MAILBOXES:
        return RoleMessageList(items=[])

    def query(session: Session) -> RoleMessageList:
        statement_ = select(RoleMessage).order_by(RoleMessage.received_at, RoleMessage.id)
        if pending:
            statement_ = statement_.where(RoleMessage.acknowledged_at.is_(None))
        if mailbox is not None:
            statement_ = statement_.where(RoleMessage.mailbox == mailbox)
        rows = session.scalars(statement_.limit(limit).offset(offset))
        return RoleMessageList(items=[_out(row) for row in rows])

    return await run_in_transaction(db, query)


def _get(session: Session, message_id: uuid.UUID, *, lock: bool = False) -> RoleMessage:
    row = session.get(RoleMessage, message_id, with_for_update=lock)
    if row is None:
        raise ResourceNotFoundError()
    return row


@router.get("/messages/{message_id}")
async def get_message(
    message_id: uuid.UUID, _key: ReaderKey, db: DbSessionFactory
) -> RoleMessageFull:
    def query(session: Session) -> RoleMessageFull:
        row = _get(session, message_id)
        return RoleMessageFull(**_out(row).model_dump(), pkesk=_b64(row.pkesk), body=_b64(row.body))

    return await run_in_transaction(db, query)


@router.post("/messages/{message_id}/ack")
async def acknowledge(
    message_id: uuid.UUID, _key: ReaderKey, db: DbSessionFactory
) -> RoleMessageOut:
    def change(session: Session) -> RoleMessageOut:
        row = _get(session, message_id, lock=True)
        if row.acknowledged_at is None:
            row.acknowledged_at = datetime.now(UTC)
            session.flush()
        return _out(row)

    return await run_in_transaction(db, change)
