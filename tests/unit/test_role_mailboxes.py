"""Operator role mailboxes (protocol v1 §9.5): abuse@, legal@… encrypted on arrival to
the operator key, never to a user and never in clear."""

import base64
import dataclasses
import os
import smtplib
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pysequoia
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from agnusmail.apps.role_key.__main__ import main as role_key_cli
from agnusmail.core.config import Settings
from agnusmail.infrastructure.openpgp import GatewayKey, generate_gateway_key, load_gateway_key
from agnusmail.infrastructure.redis.rate_limit import RateLimiter
from agnusmail.modules.addresses.rules import RESERVED_NAMES
from agnusmail.modules.inbound.antispam import Action
from agnusmail.modules.inbound.delivery import Arrival, GatewayContext, register_gateway_key
from agnusmail.modules.inbound.smtp import InboundHandler
from agnusmail.modules.jobs.handlers import REGISTRY, SCHEDULE
from agnusmail.modules.jobs.queue import JobContext
from agnusmail.modules.messages.models import Message
from agnusmail.modules.outbound.service import RecipientInternalError, parse_recipients
from agnusmail.modules.roles.delivery import deliver_to_roles
from agnusmail.modules.roles.keys import (
    OperatorKey,
    OperatorKeyError,
    generate_operator_key,
    load_operator_certificate,
    register_operator_key,
)
from agnusmail.modules.roles.models import RoleKey, RoleMessage
from agnusmail.modules.roles.reader import statement
from agnusmail.modules.roles.rules import RETENTION, ROLE_MAILBOXES, role_of
from agnusmail.testing.fakes import FakeAsyncRedis, make_app, make_session_factory, make_settings
from agnusmail.testing.openpgp import DeviceKeys, new_device
from agnusmail.testing.people import person
from tests.unit.test_antispam import FakeScanner, verdict
from tests.unit.test_domains import FakeDns, address, verified
from tests.unit.test_inbound import EXTERNAL, Gateway, inbox, open_external, smtp, with_address
from tests.unit.test_outbound import claim

DOMAIN = "mail.agnusmail.test"


@dataclasses.dataclass(frozen=True)
class Operator:
    """The operator's machine: the secret key never goes to the server."""

    tsk: Any
    key: OperatorKey


@pytest.fixture(scope="module")
def operator() -> Operator:
    secret, certificate = generate_operator_key()
    return Operator(
        pysequoia.Tsk.from_bytes(secret),
        load_operator_certificate(certificate, now=datetime.now(UTC)),
    )


@pytest.fixture(scope="module")
def signing_key() -> GatewayKey:
    return load_gateway_key(generate_gateway_key(), now=datetime.now(UTC))


@pytest.fixture
def settings() -> Settings:
    return make_settings(mail_domain=DOMAIN, max_message_recipients=5)


@pytest.fixture
def factory() -> sessionmaker[Session]:
    return make_session_factory()


@pytest.fixture
def app(settings: Settings, factory: sessionmaker[Session]) -> Any:
    return make_app(settings, factory)[0]


def start(
    settings: Settings,
    factory: sessionmaker[Session],
    signing_key: GatewayKey,
    operator_key: OperatorKey | None,
) -> Gateway:
    with factory() as session, session.begin():  # as the process does before listening
        register_gateway_key(session, signing_key)
        if operator_key is not None:
            register_operator_key(session, operator_key)
    ctx = GatewayContext.from_settings(settings, signing_key, operator_key)
    controller = Gateway(InboundHandler(factory, ctx, settings), settings)
    controller.start()
    return controller


@pytest.fixture
def gateway(
    settings: Settings,
    factory: sessionmaker[Session],
    signing_key: GatewayKey,
    operator: Operator,
) -> Iterator[Gateway]:
    controller = start(settings, factory, signing_key, operator.key)
    yield controller
    controller.stop()


def stored(factory: sessionmaker[Session]) -> list[RoleMessage]:
    with factory() as session:
        return list(session.scalars(select(RoleMessage).order_by(RoleMessage.mailbox)))


def open_role(operator: Operator, signing_key: GatewayKey, row: RoleMessage) -> bytes:
    """The operator's machine: ``pkesk || body``, signed by the gateway (spec §9)."""
    gateway_cert = pysequoia.Cert.from_bytes(signing_key.certificate)
    result = pysequoia.decrypt(
        decryptor=operator.tsk.decryptor(),
        bytes=row.pkesk + row.body,
        store=lambda _ids: [gateway_cert],
    )
    assert len(list(result.valid_sigs)) == 1
    return bytes(result.bytes or b"")


# --- which addresses -----------------------------------------------------------------


def test_every_role_mailbox_is_a_reserved_name() -> None:
    assert ROLE_MAILBOXES <= RESERVED_NAMES
    assert ROLE_MAILBOXES == {"abuse", "legal", "contact", "postmaster", "security", "privacy"}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (f"abuse@{DOMAIN}", "abuse"),
        (f"LEGAL@{DOMAIN.upper()}", "legal"),
        (f" contact@{DOMAIN} ", "contact"),
        (f"abuse@sub.{DOMAIN}", None),  # never a subdomain
        ("abuse@company.example", None),  # a user's custom domain is the user's
        (f"abuse+x@{DOMAIN}", None),  # no tags
        (f"a.buse@{DOMAIN}", None),  # no canonical folding
        (f"admin@{DOMAIN}", None),  # reserved, but not a role mailbox
        (f"alice@{DOMAIN}", None),
        ("abuse", None),
    ],
)
def test_role_of_is_exact(value: str, expected: str | None) -> None:
    assert role_of(value, DOMAIN) == expected


def test_no_account_can_register_a_role_name(app: Any) -> None:
    alice = person(app)
    for name in sorted(ROLE_MAILBOXES):
        response = alice.client.post("/v1/addresses", json={"local_part": name})
        assert response.json()["error"]["code"] == "ADDRESS_RESERVED", name


def test_retention_per_mailbox() -> None:
    assert RETENTION["legal"] >= timedelta(days=5 * 365)
    assert RETENTION["abuse"] == RETENTION["postmaster"] == RETENTION["security"]
    assert RETENTION["abuse"] == timedelta(days=365)
    assert RETENTION["contact"] == RETENTION["privacy"] == timedelta(days=180)


# --- receiving -------------------------------------------------------------------------


def test_role_mail_is_encrypted_to_the_operator_key_only(
    gateway: Gateway,
    factory: sessionmaker[Session],
    operator: Operator,
    signing_key: GatewayKey,
) -> None:
    with smtp(gateway) as client:
        assert client.sendmail("someone@example.org", [f"Abuse@{DOMAIN}"], EXTERNAL) == {}

    [row] = stored(factory)
    assert row.mailbox == "abuse" and row.key_fingerprint == operator.key.encryption_fingerprint
    assert row.size == len(row.body)
    assert row.retain_until - row.received_at == RETENTION["abuse"]
    assert b"TEST-ONLY" not in row.body and b"someone@example.org" not in row.body
    plaintext = open_role(operator, signing_key, row)
    assert plaintext.endswith(EXTERNAL)
    assert f"for <Abuse@{DOMAIN}>" in plaintext[: -len(EXTERNAL)].decode()
    with factory() as session:  # no user mailbox got anything
        assert session.scalar(select(func.count()).select_from(Message)) == 0


def test_one_copy_per_mailbox_and_users_keep_their_own(
    app: Any,
    gateway: Gateway,
    factory: sessionmaker[Session],
    operator: Operator,
    signing_key: GatewayKey,
) -> None:
    alice = person(app)
    to_alice = with_address(alice, "alice")
    recipients = [f"legal@{DOMAIN}", to_alice, f"LEGAL@{DOMAIN}", f"contact@{DOMAIN}"]
    with smtp(gateway) as client:
        assert client.sendmail("someone@example.org", recipients, EXTERNAL) == {}

    contact, legal = stored(factory)
    assert (contact.mailbox, legal.mailbox) == ("contact", "legal")
    assert legal.retain_until - legal.received_at == RETENTION["legal"]
    assert open_role(operator, signing_key, legal).endswith(EXTERNAL)
    # Alice's copy is hers alone: encrypted to her devices, not to the operator key.
    [item] = inbox(alice)
    assert open_external(alice, alice.keys, item["id"]).endswith(EXTERNAL)
    with factory() as session:
        message = session.get(Message, uuid.UUID(item["id"]))
        assert message is not None and message.body not in (contact.body, legal.body)


def test_without_an_operator_key_role_addresses_stay_unknown(
    settings: Settings, factory: sessionmaker[Session], signing_key: GatewayKey
) -> None:
    controller = start(settings, factory, signing_key, None)
    try:
        with smtp(controller) as client:
            client.mail("someone@example.org")
            assert client.rcpt(f"abuse@{DOMAIN}")[0] == 550
    finally:
        controller.stop()
    assert stored(factory) == []


def test_an_expired_operator_key_defers(
    settings: Settings,
    factory: sessionmaker[Session],
    signing_key: GatewayKey,
    operator: Operator,
) -> None:
    expired = dataclasses.replace(operator.key, expires_at=datetime.now(UTC) - timedelta(days=1))
    controller = start(settings, factory, signing_key, expired)
    try:
        with smtp(controller) as client:
            client.mail("someone@example.org")
            assert client.rcpt(f"legal@{DOMAIN}")[0] == 450  # the sender retries
    finally:
        controller.stop()
    assert stored(factory) == []


def test_a_failure_stores_nothing_for_any_recipient(
    app: Any, gateway: Gateway, factory: sessionmaker[Session]
) -> None:
    alice = person(app)
    to_alice = with_address(alice, "alice")
    handler = gateway.handler
    assert isinstance(handler, InboundHandler)
    with smtp(gateway) as client:
        client.mail("someone@example.org")
        assert client.rcpt(to_alice)[0] == 250
        assert client.rcpt(f"abuse@{DOMAIN}")[0] == 250
        # The key disappears between RCPT and DATA: all or nothing.
        handler.ctx = dataclasses.replace(handler.ctx, operator_key=None)
        assert client.data(EXTERNAL)[0] == 451
    assert stored(factory) == [] and inbox(alice) == []


def test_role_mail_respects_the_size_limit(
    gateway: Gateway, factory: sessionmaker[Session], settings: Settings
) -> None:
    big = EXTERNAL + b"x" * settings.max_message_bytes
    with smtp(gateway) as client, pytest.raises(smtplib.SMTPException):
        client.sendmail("someone@example.org", [f"abuse@{DOMAIN}"], big)
    assert stored(factory) == []


def test_a_role_name_on_a_custom_domain_belongs_to_its_owner(
    signing_key: GatewayKey, operator: Operator
) -> None:
    """``abuse@company.example`` on a domain a user verified is that user's mail."""
    factory = make_session_factory()
    settings = make_settings()  # the service domain of the domain tests
    application = make_app(settings, factory)[0]
    dns = FakeDns()
    application.state.dns_txt = dns
    alice = person(application)
    claim(alice)
    domain = verified(alice, dns, "company.example")
    address(alice, domain, "abuse")
    controller = start(settings, factory, signing_key, operator.key)
    try:
        with smtp(controller) as client:
            sent = client.sendmail("someone@example.org", ["abuse@company.example"], EXTERNAL)
            assert sent == {}
    finally:
        controller.stop()
    assert stored(factory) == []
    [item] = inbox(alice)
    assert open_external(alice, alice.keys, item["id"]).endswith(EXTERNAL)


# --- the operator key ------------------------------------------------------------------


def test_the_operator_certificate_is_published_once(
    factory: sessionmaker[Session], operator: Operator
) -> None:
    with factory() as session, session.begin():
        assert register_operator_key(session, operator.key) is True
        assert register_operator_key(session, operator.key) is False
    with factory() as session:
        [row] = session.scalars(select(RoleKey))
        assert row.material == operator.key.certificate


def test_secret_or_armored_material_is_refused() -> None:
    secret, certificate = generate_operator_key()
    now = datetime.now(UTC)
    with pytest.raises(OperatorKeyError, match="secret_key_material"):
        load_operator_certificate(secret, now=now)  # the server never takes a secret key
    armored = pysequoia.Cert.from_bytes(certificate)
    with pytest.raises(OperatorKeyError, match="armored"):
        load_operator_certificate(str(armored).encode(), now=now)
    with pytest.raises(OperatorKeyError, match="expired"):
        load_operator_certificate(certificate, now=now + timedelta(days=800))
    with pytest.raises(OperatorKeyError):  # the gateway's key has no encryption subkey
        load_operator_certificate(
            load_gateway_key(generate_gateway_key(), now=now).certificate, now=now
        )


def test_cli_generates_a_key_pair_and_never_overwrites(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret, certificate = tmp_path / "operator.key", tmp_path / "operator.cert"
    assert role_key_cli(["generate", str(secret), str(certificate)]) == 0
    fingerprint = capsys.readouterr().out.strip()
    if os.name == "posix":
        assert secret.stat().st_mode & 0o777 == 0o600
        assert certificate.stat().st_mode & 0o777 == 0o644
    key = load_operator_certificate(certificate.read_bytes(), now=datetime.now(UTC))
    assert key.fingerprint == fingerprint
    tsk = pysequoia.Tsk.from_bytes(secret.read_bytes())
    sealed = pysequoia.encrypt(
        b"probe", recipients=[pysequoia.Cert.from_bytes(key.certificate)], armor=False
    )
    assert pysequoia.decrypt(decryptor=tsk.decryptor(), bytes=sealed).bytes == b"probe"

    before = secret.read_bytes()
    assert role_key_cli(["generate", str(secret), str(tmp_path / "other.cert")]) == 1
    assert secret.read_bytes() == before and not (tmp_path / "other.cert").exists()
    assert role_key_cli(["inspect", str(certificate)]) == 0
    assert fingerprint in capsys.readouterr().out
    assert role_key_cli(["inspect", str(secret)]) == 1


# --- spam, with caution ------------------------------------------------------------------


def spam_gateway(
    settings: Settings,
    factory: sessionmaker[Session],
    signing_key: GatewayKey,
    operator: Operator,
    scanner: FakeScanner,
) -> Gateway:
    with factory() as session, session.begin():
        register_gateway_key(session, signing_key)
        register_operator_key(session, operator.key)
    ctx = GatewayContext.from_settings(settings, signing_key, operator.key)
    handler = InboundHandler(factory, ctx, settings, scanner, RateLimiter(FakeAsyncRedis()))
    controller = Gateway(handler, settings)
    controller.start()
    return controller


def test_rejected_role_only_mail_is_kept_as_spam_up_to_a_limit(
    factory: sessionmaker[Session], signing_key: GatewayKey, operator: Operator
) -> None:
    settings = make_settings(mail_domain=DOMAIN, inbound_role_spam_per_ip_per_hour=2)
    controller = spam_gateway(
        settings, factory, signing_key, operator, FakeScanner(verdict(Action.REJECT))
    )
    try:
        with smtp(controller) as client:
            for _ in range(2):  # an abuse report quoting spam is still received
                assert client.sendmail("x@example.org", [f"abuse@{DOMAIN}"], EXTERNAL) == {}
            with pytest.raises(smtplib.SMTPDataError) as refused:  # then the cap applies
                client.sendmail("x@example.org", [f"abuse@{DOMAIN}"], EXTERNAL)
            assert refused.value.smtp_code == 550
    finally:
        controller.stop()
    rows = stored(factory)
    assert len(rows) == 2 and all(row.spam for row in rows)
    assert b"X-Spam: Yes" in open_role(operator, signing_key, rows[0])


def test_rejected_mail_with_a_user_recipient_is_never_relaxed(
    app: Any, factory: sessionmaker[Session], signing_key: GatewayKey, operator: Operator
) -> None:
    alice = person(app)
    to_alice = with_address(alice, "alice")
    settings = make_settings(mail_domain=DOMAIN)
    controller = spam_gateway(
        settings, factory, signing_key, operator, FakeScanner(verdict(Action.REJECT))
    )
    try:
        with smtp(controller) as client, pytest.raises(smtplib.SMTPDataError) as refused:
            client.sendmail("x@example.org", [f"abuse@{DOMAIN}", to_alice], EXTERNAL)
        assert refused.value.smtp_code == 550
    finally:
        controller.stop()
    assert stored(factory) == [] and inbox(alice) == []


def test_clean_role_mail_is_not_marked_as_spam(
    factory: sessionmaker[Session], signing_key: GatewayKey, operator: Operator
) -> None:
    settings = make_settings(mail_domain=DOMAIN)
    controller = spam_gateway(
        settings, factory, signing_key, operator, FakeScanner(verdict(Action.ACCEPT))
    )
    try:
        with smtp(controller) as client:
            assert client.sendmail("x@example.org", [f"legal@{DOMAIN}"], EXTERNAL) == {}
    finally:
        controller.stop()
    [row] = stored(factory)
    assert row.spam is False


# --- the operator's reader (spec §9.5.1) ---------------------------------------------------


def store_role_message(
    factory: sessionmaker[Session],
    operator: Operator,
    signing_key: GatewayKey,
    mailbox: str = "abuse",
    received_at: datetime | None = None,
) -> RoleMessage:
    arrival = Arrival(
        content=EXTERNAL,
        mail_from="someone@example.org",
        helo="mx.example.org",
        peer="192.0.2.1",
        hostname=DOMAIN,
        esmtp=True,
        received_at=datetime.now(UTC),
    )
    ctx = GatewayContext.from_settings(make_settings(mail_domain=DOMAIN), signing_key, operator.key)
    with factory() as session, session.begin():
        register_gateway_key(session, signing_key)
        register_operator_key(session, operator.key)
        [row] = deliver_to_roles(
            session,
            {mailbox: f"{mailbox}@{DOMAIN}"},
            arrival,
            ctx,
            received_at or datetime.now(UTC),
        )
    return row


def reader_token(client: TestClient, operator: Operator, service: str) -> str:
    nonce = client.post("/v1/roles/challenge").json()["nonce"]
    signer = DeviceKeys(operator.tsk)
    response = client.post(
        "/v1/roles/token",
        json={
            "key_fingerprint": operator.key.fingerprint,
            "nonce": nonce,
            "signature": base64.b64encode(
                signer.sign(statement(service, operator.key.fingerprint, nonce))
            ).decode(),
        },
    )
    assert response.status_code == 200, response.text
    return str(response.json()["token"])


def test_the_reader_lists_fetches_and_acknowledges(
    app: Any,
    settings: Settings,
    factory: sessionmaker[Session],
    operator: Operator,
    signing_key: GatewayKey,
) -> None:
    older = store_role_message(
        factory, operator, signing_key, "legal", datetime.now(UTC) - timedelta(hours=1)
    )
    newer = store_role_message(factory, operator, signing_key, "contact")
    client = TestClient(app)
    auth = {"Authorization": f"Bearer {reader_token(client, operator, settings.siwe_domain)}"}

    items = client.get("/v1/roles/messages", headers=auth).json()["items"]
    assert [i["id"] for i in items] == [str(older.id), str(newer.id)]  # oldest first
    assert "body" not in items[0] and items[0]["mailbox"] == "legal"
    assert items[0]["spam"] is False and items[0]["acknowledged_at"] is None

    full = client.get(f"/v1/roles/messages/{older.id}", headers=auth).json()
    row = RoleMessage(pkesk=base64.b64decode(full["pkesk"]), body=base64.b64decode(full["body"]))
    assert open_role(operator, signing_key, row).endswith(EXTERNAL)

    first = client.post(f"/v1/roles/messages/{older.id}/ack", headers=auth).json()
    again = client.post(f"/v1/roles/messages/{older.id}/ack", headers=auth).json()
    assert first["acknowledged_at"] and again["acknowledged_at"] == first["acknowledged_at"]
    pending = client.get("/v1/roles/messages", headers=auth).json()["items"]
    assert [i["id"] for i in pending] == [str(newer.id)]
    everything = client.get(
        "/v1/roles/messages", params={"pending": "false", "mailbox": "legal"}, headers=auth
    ).json()["items"]
    assert [i["id"] for i in everything] == [str(older.id)]
    missing = client.get(f"/v1/roles/messages/{uuid.uuid4()}", headers=auth)
    assert missing.status_code == 404


def test_the_reader_must_prove_the_operator_key(
    app: Any,
    settings: Settings,
    factory: sessionmaker[Session],
    operator: Operator,
    signing_key: GatewayKey,
) -> None:
    store_role_message(factory, operator, signing_key)
    client = TestClient(app)
    assert client.get("/v1/roles/messages").status_code == 401
    bad = {"Authorization": "Bearer not-a-token"}
    assert client.get("/v1/roles/messages", headers=bad).status_code == 401

    fingerprint = operator.key.fingerprint

    def attempt(signer: DeviceKeys, nonce: str, service: str = settings.siwe_domain) -> int:
        signature = signer.sign(statement(service, fingerprint, nonce))
        return client.post(
            "/v1/roles/token",
            json={
                "key_fingerprint": fingerprint,
                "nonce": nonce,
                "signature": base64.b64encode(signature).decode(),
            },
        ).status_code

    def nonce() -> str:
        return str(client.post("/v1/roles/challenge").json()["nonce"])

    impostor = new_device()
    assert attempt(impostor, nonce()) == 401  # another key
    assert attempt(DeviceKeys(operator.tsk), nonce(), "other.example") == 401  # other service
    assert attempt(DeviceKeys(operator.tsk), "0" * 32) == 401  # nonce never issued
    used = nonce()
    assert attempt(DeviceKeys(operator.tsk), used) == 200
    assert attempt(DeviceKeys(operator.tsk), used) == 401  # single use


def test_a_user_session_does_not_open_role_mail(
    app: Any, factory: sessionmaker[Session], operator: Operator, signing_key: GatewayKey
) -> None:
    row = store_role_message(factory, operator, signing_key)
    alice = person(app)  # logged in, device bound: still not the operator
    assert alice.client.get("/v1/roles/messages").status_code == 401
    assert alice.client.get(f"/v1/roles/messages/{row.id}").status_code == 401


def test_role_mail_is_purged_after_its_retention(
    settings: Settings, factory: sessionmaker[Session], operator: Operator, signing_key: GatewayKey
) -> None:
    old = store_role_message(
        factory, operator, signing_key, "contact", datetime.now(UTC) - timedelta(days=181)
    )
    kept = store_role_message(
        factory, operator, signing_key, "legal", datetime.now(UTC) - timedelta(days=181)
    )
    REGISTRY.get("roles.purge").handler(JobContext(factory, settings), {})
    with factory() as session:
        assert session.get(RoleMessage, old.id) is None
        assert session.get(RoleMessage, kept.id) is not None
    assert any(p.kind == "roles.purge" for p in SCHEDULE)


# --- Agnusmail users writing to the operator ---------------------------------------------


def test_users_reach_role_mailboxes_through_outbound_only() -> None:
    domain = "mail.agnusmail.localhost"
    assert parse_recipients([f"Abuse@{domain}"], domain, 5, allow_roles=True) == [f"Abuse@{domain}"]
    for refused in (f"alice@{domain}", f"abuse@eu.{domain}"):
        with pytest.raises(RecipientInternalError):
            parse_recipients([refused], domain, 5, allow_roles=True)
    with pytest.raises(RecipientInternalError):  # the portal never sends to them
        parse_recipients([f"abuse@{domain}"], domain, 5)
