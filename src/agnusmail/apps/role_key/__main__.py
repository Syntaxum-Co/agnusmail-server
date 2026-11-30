"""Operator key of the role mailboxes (protocol v1 §9.5). Run on the OPERATOR's machine,
never on the server.

- ``python -m agnusmail.apps.role_key generate <secret-path> <certificate-path>``: create
  the secret key (mode 0600) and its public certificate (mode 0644); neither file is ever
  overwritten. Prints the fingerprint.
- ``python -m agnusmail.apps.role_key inspect <certificate-path>``: check a certificate the
  way the gateway does and print its fingerprints and expiry.

Only the certificate goes to the server (``AGNUSMAIL_INBOUND_ROLE_KEY_FILE``). The secret
key stays with whoever reads the role mailboxes; record each change with the admin
action ``record_rotation credential=role_key``.
"""

import argparse
import sys
from pathlib import Path

from agnusmail.modules.roles.keys import (
    OperatorKeyError,
    generate_operator_key,
    read_operator_certificate,
    write_new_file,
)


def generate(secret: Path, certificate: Path) -> int:
    for path in (secret, certificate):
        if path.exists():
            print(f"refusing to overwrite {path}", file=sys.stderr)
            return 1
    secret_data, certificate_data = generate_operator_key()
    write_new_file(secret, secret_data, 0o600)
    write_new_file(certificate, certificate_data, 0o644)
    print(read_operator_certificate(certificate).fingerprint)
    return 0


def inspect(certificate: Path) -> int:
    try:
        key = read_operator_certificate(certificate)
    except OperatorKeyError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"fingerprint: {key.fingerprint}")
    print(f"encryption subkey: {key.encryption_fingerprint}")
    print(f"expires at: {key.expires_at.isoformat()}")
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="python -m agnusmail.apps.role_key")
    commands = root.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("generate", help="new operator key (on the operator's machine)")
    gen.add_argument("secret", type=Path)
    gen.add_argument("certificate", type=Path)
    show = commands.add_parser("inspect", help="check a certificate as the gateway does")
    show.add_argument("certificate", type=Path)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "generate":
        return generate(args.secret, args.certificate)
    return inspect(args.certificate)


if __name__ == "__main__":
    sys.exit(main())
