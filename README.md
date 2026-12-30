# kmail

> **Status: Experimental.** kmail is not yet used in production and has
> not been soak-tested against live external mail exchangers (Gmail, Outlook,
> iCloud, etc.). Expect edge cases and keep a rollback path when evaluating it.

A self-hosted transactional mail server written in pure
[Kernite](https://github.com/kidandcat/kernite) (zero external runtime
dependencies, compiles to strict ISO C99). Implements a Resend-compatible
HTTP/HTTPS API, durable outbound delivery queue, inbound SMTP server, DKIM/SPF/DMARC,
and Svix-compatible webhooks.

The binary, service and configuration paths are still named `kernite-mail`.

## Requirements

- **Kernite toolchain**: [`github.com/kidandcat/kernite`](https://github.com/kidandcat/kernite)
  at commit **`e77d32785bf94cba2e384158ef69d81015c5c5ed`** (`kern 0.13.0`, which
  includes the mail `std/` modules: DNS/TCP/EDNS0, RSA/ECDSA signing, TLS 1.2 +
  `STARTTLS`, MIME, DKIM, SPF, DMARC+PSL, and SMTP).
- A C99 compiler (`clang` or `gcc`), `make`, `bash`, `openssl`, `python3` (for
  `crash-test`), and Go 1.23+ (for `interop`).

```sh
git clone https://github.com/kidandcat/kernite.git
cd kernite
git checkout e77d32785bf94cba2e384158ef69d81015c5c5ed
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
  - `GET /health` and Prometheus `GET /metrics`.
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
- **Durable queue & outbound delivery**:
  - `std/db.kn` (`SyncFull`, CRC32 WAL, `flock`) + fsynced atomic `.eml` files,
    lease-before-send, and crash recovery (`leased` -> `queued` on restart).
  - Dual DKIM signing (`rsa1` RSA-2048 + `ed1` Ed25519), MX lookup with RFC 7505
    Null MX bounce and implicit A fallback, IPv4 by default (`--outbound-ipv6`
    opt-in), opportunistic `STARTTLS` (SNI set to the remote MX host), VERP bounce
    correlation with anti-suppression-poisoning check, exponential backoff with
    CSPRNG jitter, and per-destination cap (2 items/domain/tick).
- **Security & privacy**:
  - Salted 1,000-round SHA-256 API keys (`send_only` / `full_access`, optional
    domain restriction, constant-time check, fixed-window RPM rate limiter).
  - Strict anti-open-relay, strict CRLF anti-smuggling, anti-pipelining across
    `STARTTLS`, `HELO`/`EHLO` validation, single-recipient VERP isolation, and
    DMARC `p=reject` enforcement.
  - Svix-compatible webhooks with pinned-IP SSRF guard for both HTTP and HTTPS.
  - Fail-closed `--http-tls` (aborts startup if cert/key missing) and hot-reload
    on `SIGHUP` or 30 s SHA-256 fingerprint polling.
  - Structured JSON logs omit message bodies, `Subject:` headers (to avoid
    leaking one-time login codes), API keys, and webhook secrets.
  - Unauthenticated attachment downloads enforce `Content-Disposition: attachment`,
    `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'`,
    and CRLF sanitization of `Content-Type`.

## Known Limitations

- Single-threaded `PollSet` event loop (bounded by 15 s HTTP / 30 s SMTP socket
  timeouts; not tuned for high-concurrency multi-core throughput).
- **At-least-once duplicate window**: if killed (`SIGKILL`) *after* the remote
  MTA returns `250 OK` to `DATA` and *before* the local database commits
  `status = 'delivered'`, the message is resent once on restart (zero accepted
  messages lost).
- `tags` on `POST /emails` are accepted for compatibility but ignored; `GET /emails/{id}`
  reports current `last_event` rather than a full historical event array.
- Keys are stored on disk under strict OS permissions (`0700`); no external KMS
  envelope encryption yet.
- Requires an external ACME client (such as `lego` via DNS-01 timer) for TLS
  certificate issuance and renewal.
- Not yet tested against live external MTAs or live ACME issuance.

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
  [--dns-server IP] [--dns-port PORT] [--outbound-ipv6] [--allow-loopback-webhooks] \
  [--retention-days N] [--dnsbl-zone ZONE] [--alert-webhook-url URL]

kernite-mail domain add <domain> [--bounce-domain <fqdn>] [--inbound|--no-inbound] [--data-dir PATH]
kernite-mail domain set <domain> [--bounce-domain <fqdn>] [--inbound|--no-inbound] [--data-dir PATH]
kernite-mail domain list [--data-dir PATH]
kernite-mail dns <domain> --server-ipv4 <IPv4> [--hostname FQDN] [--dns-server IP] [--dns-port PORT] [--data-dir PATH]

kernite-mail key create <name> <send_only|full_access> [domain|*] [rpm] [--data-dir PATH]
kernite-mail key list [--data-dir PATH]
kernite-mail key revoke <key_id> [--data-dir PATH]

kernite-mail webhook add <url> [--data-dir PATH]
kernite-mail webhook list [--data-dir PATH]
kernite-mail webhook remove <webhook_id> [--data-dir PATH]

kernite-mail suppression list|add|remove [email] [--data-dir PATH]
kernite-mail queue list|stats [--data-dir PATH]
kernite-mail backup <dest_dir> [--data-dir PATH]
kernite-mail restore <src_dir> [--data-dir PATH]
```

## Documentation & Licensing

- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — generic server deployment, `lego` DNS-01 TLS, firewall, caller outbox resilience, DNS audit, and rollback.
- [`docs/RESEND_COMPATIBILITY.md`](docs/RESEND_COMPATIBILITY.md) — Resend API compatibility and behavior table.
- [`LICENSE`](LICENSE) — MIT. See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for reference attributions (Mox MIT, Go BSD-3-Clause, Mozilla PSL MPL-2.0; zero AGPL/GPL code copied).
