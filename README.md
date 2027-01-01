# kmail

> **Status: In production (single-node, experimental scope).** kmail is running
> in production for transactional email delivery (live-tested with TLS 1.3
> `STARTTLS`, RSA-2048 DKIM, SPF, DMARC, and `lego` HTTP-01 ACME certificates).
> Keep a rollback path and external encrypted backups when operating it in
> production.

A self-hosted transactional mail server written in pure
[Kernite](https://github.com/kidandcat/kernite) (zero external runtime
dependencies, compiles to strict ISO C99). Implements a Resend-compatible
HTTP/HTTPS API, durable outbound delivery queue, inbound SMTP server, DKIM/SPF/DMARC,
and Svix-compatible webhooks.

The binary, service and configuration paths are still named `kernite-mail`.

## Requirements

- **Kernite toolchain**: [`github.com/kidandcat/kernite`](https://github.com/kidandcat/kernite)
  at commit **`9db896e1d6e0fddd80655606d0ca1695fc69357c`** or later (`kern 0.13.0`
  plus the `std/tls.kn` fix handling optional `CertificateRequest (13)` in TLS 1.3
  and TLS 1.2 clients).
  > **Important:** Do **not** build kmail with older Kernite commits such as
  > `e77d327`: servers that send an optional `CertificateRequest` during
  > `STARTTLS` (including Gmail) fail the TLS handshake on `e77d327`, causing
  > opportunistic `STARTTLS` to fall back to plaintext (logged as
  > `smtp_starttls_fallback`).
- A C99 compiler (`clang` or `gcc`), `make`, `bash`, `openssl`, `python3` (for
  `crash-test` and `deploy/kernite-mail-backup.py`), and Go 1.23+ (for `interop`).

```sh
git clone https://github.com/kidandcat/kernite.git
cd kernite
git checkout 9db896e1d6e0fddd80655606d0ca1695fc69357c
./bootstrap.sh
export PATH="$PWD/build:$PATH"
```

## Features

- **Resend-compatible HTTP/1.1 API** (with optional native HTTPS via `--http-tls`):
  - `POST /emails`, `POST /emails/batch` (`strict` atomic dry-run or `permissive`),
    `POST /emails/{id}/cancel`, `scheduled_at` (ISO 8601, rejects invalid/past/>30d
    with `422`), `Idempotency-Key` (24 h cache, `409` on mismatch).
  - Supports both base64 attachment strings and `resend-go/v2` JSON `[]int` byte arrays.
  - `GET /emails`, `GET /emails/{id}`, `GET /emails/receiving`,
    `GET /emails/receiving/{id}/attachments[/{att_id}]`, and expiring
    HMAC-SHA256 signed `GET /attachments/download/{att_id}`.
  - `GET/POST /domains` and live DNS-backed `POST /domains/{id}/verify`.
  - `GET /health`, `GET /backup-health` (reads `<data_dir>/backup-health.json`
    and reports `ok s3_age_s=...` or `fail: ...`), and Prometheus `GET /metrics`.
  - `POST /admin/backup` (`full_access` only): takes a consistent hot snapshot
    into `<data_dir>/.backup-stage` without stopping the server (single-threaded
    event loop guarantees zero concurrent writers).
- **Multi-domain & non-disruptive DNS**:
  - Single global server identity (`--hostname`, e.g. `mail.example.com`) used
    for `EHLO`, `PTR`, TLS certificates, bounce-subdomain `MX`, and
    `Authentication-Results`.
  - Per-domain aligned bounce subdomain (default `bounce.<domain>`) for VERP
    envelope senders (`bounces+<id>@bounce.<domain>`). Existing root `MX`, `SPF`,
    and `_dmarc` records stay untouched when inbound is disabled (the default).
  - `kernite-mail dns <domain> --server-ipv4 <IPv4>` queries published DNS and
    prints `[OK]`, `[ADD]`, `[KEEP]`, or `[CONFLICT]` without proposing to
    overwrite existing `MX`, `SPF`, or `DMARC` records silently.
  - General inbound email on port 25 is disabled by default per domain (opt in
    with `--inbound`).
- **Durable queue, outbound delivery & disaster recovery**:
  - `std/db.kn` (`SyncFull`, CRC32 WAL, `flock`) + fsynced atomic `.eml` files,
    lease-before-send, and crash recovery (`leased` -> `queued` on restart).
  - Default RSA-2048 DKIM signing (`rsa1`); optional Ed25519 (`ed1`) opt-in via
    `--dkim-ed25519` / `KM_DKIM_ED25519=true`.
  - MX lookup with RFC 7505 Null MX bounce and implicit A fallback, IPv4 by
    default (`--outbound-ipv6` opt-in), opportunistic `STARTTLS` (SNI set to the
    remote MX host, logging negotiated TLS version, IANA cipher, sanitized SMTP
    reply, and mandatory `warn` events on any plaintext fallback).
  - Safe DR primitives: `--no-outbound` (run API/inbound without draining queue),
    `restore --quarantine-pending` (quarantine due `queued`/`leased` items while
    leaving future `scheduled_at` items untouched), `queue quarantine|release`,
    `domain add --reuse-keys`, and `key import --key-file`.
  - `deploy/kernite-mail-backup.py`: 15-minute consistent hot encrypted S3
    backups (OpenSSL `aes-256-cbc -pbkdf2 -iter 200000 -md sha256` + HMAC-SHA256
    manifest verification, read-back confirmation, 7d full / 30d daily retention).
- **Security & privacy**:
  - Salted 1,000-round SHA-256 API keys (`send_only` / `full_access`, optional
    domain restriction, constant-time check, fixed-window RPM rate limiter).
  - Strict anti-open-relay, strict CRLF anti-smuggling, anti-pipelining across
    `STARTTLS`, `HELO`/`EHLO` validation, single-recipient VERP isolation, and
    DMARC `p=reject` enforcement.
  - Svix-compatible webhooks with pinned-IP SSRF guard for both HTTP and HTTPS.
  - Fail-closed `--http-tls` (aborts startup if cert/key missing) and hot-reload
    on `SIGHUP` or 30 s SHA-256 fingerprint polling.
  - Structured JSON logs omit message bodies, `Subject:` headers, API keys, and
    webhook secrets.
  - Unauthenticated attachment downloads enforce `Content-Disposition: attachment`,
    `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'`,
    and CRLF sanitization of `Content-Type`.

## Known Limitations

- Single-threaded `PollSet` event loop (bounded by 15 s HTTP / 30 s SMTP socket
  timeouts; not tuned for high-concurrency multi-core throughput).
- **At-least-once duplicate window**: if killed (`SIGKILL`) *after* the remote
  MTA returns `250 OK` to `DATA` and *before* the local database commits
  `status = 'delivered'`, the message is resent once on restart (zero accepted
  messages lost). On DR restore, pass `--quarantine-pending` so due messages
  from an older snapshot are quarantined instead of re-sent.
- `tags` on `POST /emails` are accepted for compatibility but ignored; `GET /emails/{id}`
  reports current `last_event` rather than a full historical event array.
- Keys are stored on disk under strict OS permissions (`0700`); no external KMS
  envelope encryption yet.
- Requires an external ACME client (such as `lego` via HTTP-01 or DNS-01 timer)
  for TLS certificate issuance and renewal.

## Quick Start

```sh
make fmt          # check/apply canonical Kernite formatting
make check        # kern check --json -Werror on src/*.kn and tests/*.kn
make all          # build build/kernite-mail with strict ISO C99 flags
make test         # run unit_test and fuzz_test (10,000 mutations)
make interop      # bidirectional loopback interop (Go, resend-go/v2, DKIM, SPF, Svix, OpenSSL, HTTPS)
make crash-test   # mid-delivery SIGKILL crash recovery test
make linux-c      # emit portable ISO C99 under build/linux/
```

If `kern` is not on your `PATH`, pass `KERN=/path/to/kern`.

## CLI Summary

```sh
kernite-mail serve [--data-dir PATH] [--hostname FQDN] [--server-ipv4 IPv4] \
  [--http-bind IP] [--http-port PORT] [--http-tls] \
  [--smtp-bind IP] [--smtp-port PORT] [--smtp-outbound-port PORT] \
  [--tls-cert PEM] [--tls-key PEM] [--public-base-url URL] \
  [--dns-server IP] [--dns-port PORT] [--outbound-ipv6] [--no-outbound] \
  [--dkim-ed25519] [--allow-loopback-webhooks] [--backup-max-age-sec N] \
  [--retention-days N] [--dnsbl-zone ZONE] [--alert-webhook-url URL]

kernite-mail domain add <domain> [--bounce-domain <fqdn>] [--dkim-selector <sel>] [--inbound|--no-inbound] [--reuse-keys] [--data-dir PATH]
kernite-mail domain set <domain> [--bounce-domain <fqdn>] [--dkim-selector <sel>] [--inbound|--no-inbound] [--data-dir PATH]
kernite-mail domain list [--data-dir PATH]
kernite-mail dns <domain> --server-ipv4 <IPv4> [--hostname FQDN] [--dns-server IP] [--dns-port PORT] [--data-dir PATH]

kernite-mail key create <name> <send_only|full_access> [domain|*] [rpm] [--data-dir PATH]
kernite-mail key import <name> <send_only|full_access> [domain|*] [rpm] --key-file <json> [--data-dir PATH]
kernite-mail key list [--data-dir PATH]
kernite-mail key revoke <key_id> [--data-dir PATH]

kernite-mail webhook add <url> [--data-dir PATH]
kernite-mail webhook list [--data-dir PATH]
kernite-mail webhook remove <webhook_id> [--data-dir PATH]

kernite-mail suppression list|add|remove [email] [--data-dir PATH]
kernite-mail queue list|stats|quarantine|release <item_id|all> [--data-dir PATH]
kernite-mail backup <dest_dir> [--data-dir PATH]
kernite-mail restore <src_dir> [--quarantine-pending] [--data-dir PATH]
kernite-mail s3-reindex [--verify-blobs] [--data-dir PATH]
```


## Permanent S3 Archive & Inbound Retention

- Emails (inbound and outbound raw `.eml`, attachments, and self-describing `.meta.json` sidecars) are archived permanently in an S3-compatible bucket configured via `KM_STORE_S3_*` (`deploy/s3-store.env.example`). No retention reaper deletes messages, attachments, or failed webhook bodies.
- Local disk acts only as a durable fsynced spool: SMTP returns `250` only after fsync + DB commit (`451` on storage failure), and local spool copies are released only after S3 upload + read-back size & SHA-256 verification.
- Suspect inbound mail (DMARC `p=reject`/`p=quarantine`, SPF fail without DKIM, missing `From`) is accepted, tagged with `X-Kmail-Spam: yes (...)`, and searchable via `GET /emails/receiving?spam=true|false&q=...&from=...&to=...&since=...&until=...`.
- Raw `.eml` and attachments are served transparently from local spool or S3 via `/emails/receiving/{id}/raw`, `/emails/{id}/raw`, and HMAC-signed `/raw/download/{id}` and `/attachments/download/{att_id}`.
- Rebuild the entire SQLite archive index from S3 at any time with `kernite-mail s3-reindex [--verify-blobs]` or `POST /admin/s3-reindex`.
- Unauthenticated `GET /disk-health` reports disk space, spool size, oldest pending S3 upload age, and estimated daily growth (populated by `kernite-mail-backup.py disk-check` / backup runs).
- Hot admin endpoints (`full_access`): `PATCH /domains/{id}`, `GET/POST/DELETE /api-keys`, `GET/POST/DELETE /webhooks`, and `POST /admin/s3-reindex`.

## Documentation & Licensing

- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — generic server deployment, `lego` HTTP-01/DNS-01 TLS, 15-min encrypted S3 hot backups, DR restore flags, firewall, caller outbox resilience, DNS audit, and rollback.
- [`docs/RESEND_COMPATIBILITY.md`](docs/RESEND_COMPATIBILITY.md) — Resend API compatibility and behavior table.
- [`deploy/`](deploy/) — generic systemd units, env templates, `kernite-mail-cert.sh`, and `kernite-mail-backup.py`.
- [`LICENSE`](LICENSE) — MIT. See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for reference attributions (Mox MIT, Go BSD-3-Clause, Mozilla PSL MPL-2.0; zero AGPL/GPL code copied).
