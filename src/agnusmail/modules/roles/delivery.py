"""Encryption on arrival for the operator role mailboxes (protocol v1 §9.5).

Same path as a user's external mail (§9): in memory, signed by the gateway key, then
encrypted — here to the operator key only — and stored as ciphertext. Nothing is
written in clear. Not end-to-end encrypted to a user: the operator reads these
mailboxes, as the service's terms and privacy policy say.
"""

from datetime import datetime

from sqlalchemy.orm import Session

from agnusmail.infrastructure.openpgp import encrypt_to_certificates
from agnusmail.modules.inbound.delivery import (
    Arrival,
    GatewayContext,
    MessageTooLargeError,
    RecipientUnavailableError,
)
from agnusmail.modules.roles.models import RoleMessage
from agnusmail.modules.roles.rules import RETENTION, role_of


class RoleKeyUnavailableError(RecipientUnavailableError):
    """No operator key, or it expired: temporary, the sender retries."""


def split_recipients(recipients: list[str], mail_domain: str) -> tuple[list[str], dict[str, str]]:
    """(user addresses, role → the address it was reached by). One copy per role."""
    users: list[str] = []
    roles: dict[str, str] = {}
    for address in recipients:
        role = role_of(address, mail_domain)
        if role is None:
            users.append(address)
        else:
            roles.setdefault(role, address)
    return users, roles


def deliver_to_roles(
    session: Session,
    roles: dict[str, str],
    arrival: Arrival,
    ctx: GatewayContext,
    now: datetime,
) -> list[RoleMessage]:
    """One encrypted message per role mailbox, in the caller's transaction. Any failure
    raises and nothing is written (the SMTP reply is then temporary)."""
    if not roles:
        return []
    key = ctx.operator_key
    if key is None or not key.usable(now):
        raise RoleKeyUnavailableError()
    stored: list[RoleMessage] = []
    for role, address in sorted(roles.items()):
        plaintext = arrival.for_recipient(address)
        encrypted = encrypt_to_certificates(plaintext, [key.certificate], ctx.signing_key)
        del plaintext
        if len(encrypted.body) > ctx.max_message_bytes:
            raise MessageTooLargeError()
        pkesk = encrypted.pkesks.get(key.encryption_fingerprint)
        if pkesk is None or len(encrypted.pkesks) != 1:
            raise RuntimeError("the operator certificate was not usable for encryption")
        message = RoleMessage(
            mailbox=role,
            key_fingerprint=key.encryption_fingerprint,
            pkesk=pkesk,
            body=encrypted.body,
            size=len(encrypted.body),
            received_at=now,
            retain_until=now + RETENTION[role],
            spam=arrival.spam,
        )
        session.add(message)
        stored.append(message)
    session.flush()
    return stored
