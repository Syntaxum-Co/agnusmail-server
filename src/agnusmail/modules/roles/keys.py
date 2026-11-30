"""The operator key of the role mailboxes (protocol v1 §9.5).

The gateway encrypts role mail to this key's **public certificate**, read from a file
(``AGNUSMAIL_INBOUND_ROLE_KEY_FILE``). The secret key is generated and kept on the
operator's machine, never on the server: ``generate_operator_key`` exists for that
machine (``python -m agnusmail.apps.role_key generate``), and nothing here or in any
server process can open role mail: ``inspect_device_certificate`` refuses secret-key
material.

The key follows the device profile (§3.1: Ed25519 primary and signing subkey,
ML-KEM-768+X25519 encryption subkey, at most two years), so it is encrypted to exactly
like a user's device.
"""

import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pysequoia
from sqlalchemy import select
from sqlalchemy.orm import Session

from agnusmail.infrastructure.openpgp import CertificateRejectedError, inspect_device_certificate
from agnusmail.modules.roles.models import RoleKey

OPERATOR_KEY_VALIDITY_SECONDS = 730 * 86400


class OperatorKeyError(ValueError):
    pass


@dataclass(frozen=True)
class OperatorKey:
    certificate: bytes  # public
    fingerprint: str
    encryption_fingerprint: str  # what the PKESK of each role message names
    expires_at: datetime

    def usable(self, now: datetime) -> bool:
        return self.expires_at > now


def load_operator_certificate(data: bytes, *, now: datetime) -> OperatorKey:
    """A protocol v1 public certificate; secret material, armor or an expired or
    malformed certificate is refused."""
    try:
        described = inspect_device_certificate(data, now=now)
    except CertificateRejectedError as exc:
        raise OperatorKeyError(f"not a usable operator certificate: {exc.reason}") from exc
    return OperatorKey(
        certificate=data,
        fingerprint=described.fingerprint,
        encryption_fingerprint=described.encryption_fingerprint,
        expires_at=described.expires_at,
    )


def read_operator_certificate(path: Path) -> OperatorKey:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise OperatorKeyError(f"{path.name}: file not found") from exc
    return load_operator_certificate(data, now=datetime.now(UTC))


def register_operator_key(session: Session, key: OperatorKey) -> bool:
    """Record the certificate (idempotent). True when it was new."""
    exists = session.scalar(select(RoleKey.id).where(RoleKey.fingerprint == key.fingerprint))
    if exists is not None:
        return False
    session.add(
        RoleKey(
            fingerprint=key.fingerprint,
            encryption_fingerprint=key.encryption_fingerprint,
            material=key.certificate,
            expires_at=key.expires_at,
        )
    )
    session.flush()
    return True


def generate_operator_key() -> tuple[bytes, bytes]:
    """(secret key, public certificate), binary. For the operator's machine only."""
    tsk = pysequoia.Tsk.generate(
        profile=pysequoia.Profile.RFC9580,
        signing_algorithm=pysequoia.SigningAlgorithm.Ed25519,
        encryption_algorithm=pysequoia.EncryptionAlgorithm.MLKEM768_X25519,
        validity_seconds=OPERATOR_KEY_VALIDITY_SECONDS,
    )
    certificate = bytes(tsk.extract_certificate())
    load_operator_certificate(certificate, now=datetime.now(UTC))  # proves the profile
    return bytes(tsk), certificate


def write_new_file(path: Path, data: bytes, mode: int) -> None:
    """Create ``path`` with ``mode``; refuses to replace an existing file."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
