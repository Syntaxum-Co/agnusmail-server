# Changelog

All notable changes are listed here. The project follows
[Semantic Versioning](https://semver.org/); before 1.0, minor versions may break things.

## Unreleased

- Add: operator role mailboxes (spec §9.5). With `AGNUSMAIL_INBOUND_ROLE_KEY_FILE` (the
  public certificate of an operator key), the gateway accepts `abuse@`, `legal@`,
  `contact@`, `postmaster@`, `security@` and `privacy@` on the service domain and stores
  them encrypted to that key only (`role_messages`, with a retention date per mailbox).
  Without it they still answer `550`. New `python -m agnusmail.apps.role_key` to create
  the key pair on the operator's machine; `record_rotation` accepts `role_key`.
  Migration `20261130_0029`.
- Add: reader API for the operator role mailboxes (`/v1/roles/challenge`, `/token`,
  `/messages`, `/messages/{id}`, `/messages/{id}/ack`; spec §9.5.1), authenticated by a
  signature of the operator key. Daily `roles.purge` deletes role mail past its retention.
- Add: role-only mail that Rspamd would reject is kept as spam (`spam = true`), up to
  `AGNUSMAIL_INBOUND_ROLE_SPAM_PER_IP_PER_HOUR` per client IP; mail with any user
  recipient is never relaxed.
- Change: outbound submissions may address the service's role mailboxes (not E2EE);
  every other address on the service's domain is still `RECIPIENT_INTERNAL`.
- Add: view-once secure-portal messages (`view_seconds`, 60–3600 s). The first
  `POST /v1/portal/access` of a link opens a window of that length; after it the link
  answers 404 and, once every link was opened, the message is deleted. View-once links
  take no replies. New `POST /v1/portal/link` shows a link's details without the
  envelope (and without starting the window). Migration `20261127_0028`.
- Add: `POST /v1/portal/access` also returns `recipient`, the address the link was made
  for, so a portal reply can carry it as its From. Before, the web client wrote the
  sender's own address there, and answering that reply went back to the sender.
- Change: publishing a device certificate whose primary key is already on another
  device answers `409 DEVICE_KEY_IN_USE` instead of the generic `409 CONFLICT`, which
  tells clients to retry. Clients that matched `CONFLICT` here should match the new code.
- Fix: outbound and secure-portal submissions accept SEIPD packets with partial body
  lengths (RFC 9580 §4.2.1.4), as OpenPGP.js writes them for any message over 512 bytes.
  Before, such messages were refused with `ENVELOPE_INVALID` (`partial_length`).
- Fix: Unix timestamps in signed requests (device certificates and revocations, recovery
  keys, account migrations, passkey registration) are limited to 9999-12-31T23:59:59Z.
  A later value was answered with a 500, including on `POST /v1/recovery/migrations`,
  which needs no session; it is now a 422 `VALIDATION_ERROR`.
- Security: `/openapi.json` is served only in the `local` environment (the interactive
  docs were already off everywhere).

## 0.1.0 — 2026-11-21

First public release.

- End-to-end encrypted e-mail backend: OpenPGP v6 with ML-KEM-768 + X25519, device keys
  attested by the account's Ethereum wallet (EIP-712), Sign-In with Ethereum and
  passkeys.
- Inbound SMTP gateway that encrypts on arrival; outbound SMTP (not end-to-end
  encrypted, clearly labeled); secure portal for external recipients.
- Account recovery with an encrypted backup; per-user audit hash chain; two-operator
  administration; abuse limits from metadata only.
- Extension points (`agnusmail.extensions`) and test helpers (`agnusmail.testing`).
- Licensed under the Apache License 2.0.
