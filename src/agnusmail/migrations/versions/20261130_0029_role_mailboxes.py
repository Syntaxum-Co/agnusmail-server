"""operator role mailboxes: operator key certificates and encrypted role mail

Revision ID: 20261130_0029
Revises: 20261127_0028
Create Date: 2026-11-30

- role_keys: public certificates of the operator keys (protocol v1 §9.5), kept forever.
- role_messages: mail to abuse@, legal@, contact@, postmaster@, security@ and privacy@
  on the service domain, encrypted on arrival to the operator key (ciphertext only),
  with the date it may be purged, the antispam verdict and when the operator's reader
  acknowledged it.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261130_0029"
down_revision: str | None = "20261127_0028"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MAILBOXES = "'abuse', 'contact', 'legal', 'postmaster', 'privacy', 'security'"


def upgrade() -> None:
    op.create_table(
        "role_keys",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("encryption_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("material", sa.LargeBinary(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "length(material) BETWEEN 1 AND 16384", name=op.f("ck_role_keys_material_length")
        ),
        sa.CheckConstraint(
            "fingerprint ~ '^[0-9a-f]{64}$'", name=op.f("ck_role_keys_fingerprint_hex")
        ),
        sa.CheckConstraint(
            "encryption_fingerprint ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_role_keys_encryption_fingerprint_hex"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_role_keys")),
        sa.UniqueConstraint("fingerprint", name=op.f("uq_role_keys_fingerprint")),
        sa.UniqueConstraint(
            "encryption_fingerprint", name=op.f("uq_role_keys_encryption_fingerprint")
        ),
    )
    op.create_table(
        "role_messages",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("mailbox", sa.String(length=16), nullable=False),
        sa.Column("key_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("pkesk", sa.LargeBinary(), nullable=False),
        sa.Column("body", sa.LargeBinary(), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retain_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("spam", sa.Boolean(), nullable=False),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            f"mailbox IN ({MAILBOXES})", name=op.f("ck_role_messages_mailbox_valid")
        ),
        sa.CheckConstraint("size = length(body)", name=op.f("ck_role_messages_size_matches_body")),
        sa.CheckConstraint("size > 0", name=op.f("ck_role_messages_size_positive")),
        sa.CheckConstraint(
            "length(pkesk) BETWEEN 1 AND 4096", name=op.f("ck_role_messages_pkesk_length")
        ),
        sa.CheckConstraint(
            "retain_until > received_at", name=op.f("ck_role_messages_retention_after_arrival")
        ),
        sa.ForeignKeyConstraint(
            ["key_fingerprint"],
            ["role_keys.encryption_fingerprint"],
            name=op.f("fk_role_messages_key_fingerprint_role_keys"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_role_messages")),
    )
    op.create_index(
        op.f("ix_role_messages_mailbox_received_at"),
        "role_messages",
        ["mailbox", "received_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_role_messages_retain_until"), "role_messages", ["retain_until"], unique=False
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_role_messages_retain_until"), table_name="role_messages")
    op.drop_index(op.f("ix_role_messages_mailbox_received_at"), table_name="role_messages")
    op.drop_table("role_messages")
    op.drop_table("role_keys")
