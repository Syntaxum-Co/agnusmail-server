"""Operator role mailboxes (protocol v1 §9.5). Ciphertext and public keys only.

- ``role_keys``: public certificates of the operator keys the gateway encrypts role mail
  to (device profile §3.1). The private key never reaches the server: it is generated
  and kept on the operator's machine. Kept forever, like ``gateway_keys``, so every
  stored message names a known key.
- ``role_messages``: one received message per role mailbox, ``pkesk || body`` being an
  OpenPGP message only the operator key opens, signed inside by the gateway key (§9).
  ``retain_until`` comes from ``rules.RETENTION`` at arrival; ``spam`` is the antispam
  verdict (role mail is accepted even when Rspamd would reject it, within limits: abuse
  reports quote spam); ``acknowledged_at`` is set by the operator's reader.
"""

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from agnusmail.infrastructure.database.base import Base
from agnusmail.modules.roles.rules import ROLE_MAILBOXES

MAILBOX_LIST = ", ".join(f"'{name}'" for name in sorted(ROLE_MAILBOXES))


class RoleKey(Base):
    __tablename__ = "role_keys"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    encryption_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    material: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )

    __table_args__ = (
        UniqueConstraint("fingerprint"),
        UniqueConstraint("encryption_fingerprint"),
        CheckConstraint("length(material) BETWEEN 1 AND 16384", name="material_length"),
        CheckConstraint("fingerprint ~ '^[0-9a-f]{64}$'", name="fingerprint_hex").ddl_if(
            dialect="postgresql"
        ),
        CheckConstraint(
            "encryption_fingerprint ~ '^[0-9a-f]{64}$'", name="encryption_fingerprint_hex"
        ).ddl_if(dialect="postgresql"),
    )


class RoleMessage(Base):
    __tablename__ = "role_messages"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    mailbox: Mapped[str] = mapped_column(String(16), nullable=False)
    # Encryption subkey the PKESK is for.
    key_fingerprint: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("role_keys.encryption_fingerprint", ondelete="RESTRICT"),
        nullable=False,
    )
    pkesk: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    body: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)  # SEIPDv2
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    retain_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    spam: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        CheckConstraint(f"mailbox IN ({MAILBOX_LIST})", name="mailbox_valid"),
        CheckConstraint("size = length(body)", name="size_matches_body"),
        CheckConstraint("size > 0", name="size_positive"),
        CheckConstraint("length(pkesk) BETWEEN 1 AND 4096", name="pkesk_length"),
        CheckConstraint("retain_until > received_at", name="retention_after_arrival"),
        Index(None, "mailbox", "received_at"),
        Index(None, "retain_until"),
    )
