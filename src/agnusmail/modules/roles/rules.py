"""Operator role mailboxes (protocol v1 §9.5): which addresses they are, and how long
their mail is kept.

``abuse@``, ``legal@`` and the others below belong to the operator of the service, not
to any user. Every name is also reserved in the address registry (``addresses.rules``),
so no account can hold one, and the gateway routes only ``<name>@<mail_domain>``: never a
subdomain and never a user's custom domain (``abuse@company.example`` on a domain a user
verified is that user's address). The list is fixed in code on purpose: a setting that
could point this route at other addresses would be a way to read users' mail.
"""

from datetime import timedelta

from agnusmail.modules.addresses.rules import RESERVED_NAMES

# Mailbox → how long its messages are kept (then purged; legal requests may be held).
RETENTION: dict[str, timedelta] = {
    "abuse": timedelta(days=365),
    "postmaster": timedelta(days=365),
    "security": timedelta(days=365),
    "legal": timedelta(days=5 * 365 + 1),  # five years, leap day included
    "contact": timedelta(days=180),
    "privacy": timedelta(days=180),
}
ROLE_MAILBOXES = frozenset(RETENTION)
assert ROLE_MAILBOXES <= RESERVED_NAMES  # no account may ever hold one


def role_of(address: str, mail_domain: str) -> str | None:
    """The role mailbox ``address`` names, or None. Exact: ``<role>@<mail_domain>``,
    letters in any case, nothing else (no tags, dots or subdomains)."""
    local_part, separator, domain = address.strip().rpartition("@")
    if not separator or domain.lower() != mail_domain.lower():
        return None
    role = local_part.lower()
    return role if role in ROLE_MAILBOXES else None
