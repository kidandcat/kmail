# Deployment Guide (Generic Linux Server)

This guide uses RFC 2606 documentation domains (`example.com`, `example.org`)
and RFC 5737 / RFC 3849 documentation IP addresses (`192.0.2.10`, `2001:db8::10`,
`198.51.100.20`, `203.0.113.30`).

## Architecture Overview

- One global mail-server hostname (for example `mail.example.com`) handles
  `EHLO`, reverse DNS (`PTR`), TLS certificates, bounce-subdomain `MX`, and the
  HTTPS API across all customer domains.
- Client domains keep their existing root `MX`, root `SPF`, and `_dmarc`
  records untouched by default:
  - Each domain gets an aligned bounce/envelope subdomain (default:
    `bounce.<domain>`, e.g. `bounce.example.org`) that carries its own `MX` and
    `SPF` records.
  - Port 25 accepts **only** VERP bounces (`bounces+<id>@bounce.<domain>`) on
    bounce subdomains. General inbound email on the root domain is **disabled by
    default** and can be opted in per domain with `--inbound`.
- Port `443/tcp` is never bound, so the host can share a reverse proxy or act
  as a standby node.

## 1. TLS Certificate Provisioning (`lego` HTTP-01 or DNS-01)

Using host-managed `lego` keeps ACME credentials out of the internet-facing
port-25 daemon.

### HTTP-01 (no DNS credentials on the mail server)
1. Install `lego` to `/usr/bin/lego` (or set `KM_LEGO_BIN` in `lego.env`).
2. Copy `deploy/lego.env.example` to `/etc/kernite-mail/lego.env` (`0600 root:root`):
   ```dotenv
   KM_HOSTNAME=mail.example.com
   KM_ACME_EMAIL=ops@example.com
   KM_ACME_HTTP_PORT=:80
   KM_ACME_WEBROOT=
   ```
   If another reverse proxy (such as Caddy) already owns port `80`, set
   `KM_ACME_WEBROOT=/var/lib/kernite-mail-acme` and serve
   `/.well-known/acme-challenge/*` from that directory.
3. Install `deploy/kernite-mail-cert.sh` to `/usr/local/sbin/kernite-mail-cert.sh`
   (`0750 root:root`), plus `deploy/kernite-mail-cert.service` and
   `deploy/kernite-mail-cert.timer`, then run:
   ```sh
   systemctl daemon-reload
   systemctl start kernite-mail-cert.service
   systemctl enable --now kernite-mail-cert.timer
   ```
   Certificates are written to `/etc/kernite-mail/tls/{fullchain.pem,privkey.pem}`
   (`0440 root:kernite-mail`). `kernite-mail` hot-reloads on `SIGHUP` and also
   polls the combined SHA-256 fingerprint every 30 seconds.

## 2. Service Installation & Least Privilege

1. Create user and directories:
   ```sh
   useradd --system --no-create-home --shell /usr/sbin/nologin kernite-mail
   mkdir -p /opt/kernite-mail /etc/kernite-mail /etc/kernite-mail/tls /var/lib/kernite-mail /var/lib/kernite-mail-acme /var/backups/kernite-mail
   chown kernite-mail:kernite-mail /var/lib/kernite-mail
   chmod 0700 /var/lib/kernite-mail /var/backups/kernite-mail
   ```
2. Build on Linux `x86_64` using Kernite commit
   `9db896e1d6e0fddd80655606d0ca1695fc69357c` or newer (required for optional
   TLS `CertificateRequest` support):
   ```sh
   make all
   install -m 0755 build/kernite-mail /opt/kernite-mail/kernite-mail
   ```
3. Copy `deploy/kernite-mail.env.example` to `/etc/kernite-mail/kernite-mail.env`
   (`0640 root:kernite-mail`) and adjust:
   ```dotenv
   KM_HOSTNAME=mail.example.com
   KM_SERVER_IPV4=192.0.2.10
   KM_HTTP_BIND=0.0.0.0
   KM_HTTP_PORT=8443
   KM_HTTP_TLS=true
   KM_SMTP_BIND=0.0.0.0
   KM_SMTP_PORT=25
   KM_PUBLIC_BASE_URL=https://mail.example.com:8443
   KM_OUTBOUND_IPV6=false
   ```
4. Install and start `deploy/kernite-mail.service`:
   ```sh
   install -m 0644 deploy/kernite-mail.service /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now kernite-mail.service
   ```
   With `--http-tls=true`, startup fails closed (`exit 1`) if `--tls-cert` or
   `--tls-key` is missing or invalid.

## 3. Cross-Host API Access & Firewall

The HTTP API runs **native HTTPS** on `:8443` using the server certificate for
`mail.example.com`. Restrict firewall access strictly to trusted hosts:
- `22/tcp` (or your configured SSH port): operator access
- `25/tcp`: public (inbound SMTP / VERP bounces)
- `80/tcp`: public (only when using standalone `lego` HTTP-01)
- `8443/tcp`: allow **only** trusted application server IPs (for example
  `198.51.100.20`, `203.0.113.30`) and your uptime monitor.

Monitor:
- `https://mail.example.com:8443/health` (HTTP `200`, TLS expiry, latency)
- `https://mail.example.com:8443/backup-health` (HTTP `200`, body starts with `ok `)
- `tcp://mail.example.com:25` or `starttls://mail.example.com:25`

## 4. Handling Link Failures (No Silent Email Loss)

- **Interactive emails (login codes, magic links)**: use a short timeout (e.g.
  5 s) plus 1 retry with the same `Idempotency-Key` header (cached for 24 h).
  If still unreachable, surface an explicit error to the caller/UI and fire an
  alert — never drop silently.
- **Asynchronous notifications**: enqueue outbound jobs in a durable local
  outbox on the calling application's database with a deterministic
  `Idempotency-Key`, exponential backoff on network errors / `429` / `5xx`, and
  dead-letter alerting.

## 5. Domain Setup & Live DNS Audit

```sh
sudo -u kernite-mail /opt/kernite-mail/kernite-mail domain add example.org \
  --data-dir /var/lib/kernite-mail --bounce-domain bounce.example.org --no-inbound
sudo -u kernite-mail /opt/kernite-mail/kernite-mail dns example.org \
  --data-dir /var/lib/kernite-mail --hostname mail.example.com --server-ipv4 192.0.2.10
```

Using `a:mail.example.com` instead of `ip4:192.0.2.10` in `bounce.<domain>` SPF
records simplifies future server migrations to updating only the `A` record of
`mail.example.com` and the hosting provider's `PTR` record.

Enable `KM_OUTBOUND_IPV6=true` only after configuring IPv6 reverse DNS (for
example `2001:db8::10` -> `mail.example.com.`) and adding `ip6:` to the bounce
subdomain SPF record.

## 6. Hot Encrypted S3 Backups (15-Minute Cadence)

`mail.db` uses Kernite's `std/db` (`KERNDB01`) engine rather than SQLite, so
Litestream does not apply. Instead, `deploy/kernite-mail-backup.py` takes a
consistent single-threaded hot snapshot via `POST /admin/backup` (zero
downtime), bundles `data/` and `/etc/kernite-mail/`, encrypts with OpenSSL
`aes-256-cbc -pbkdf2 -iter 200000 -md sha256`, records an HMAC-SHA256 tag and
SHA-256 hashes in `latest.json`, uploads to S3-compatible storage, reads back
`latest.json` to confirm persistence, applies retention (7 d full, 30 d daily,
min 16 snapshots), and atomically writes `<data_dir>/backup-health.json`.

1. Create a bucket-scoped S3 credential and store it with a random
   `KM_BACKUP_ENC_KEY` in `/etc/kernite-mail/backup-s3.env` (`0600 root:root`,
   see `deploy/backup-s3.env.example`). Keep a copy of `KM_BACKUP_ENC_KEY`
   off-host!
2. Install `deploy/kernite-mail-backup.py` to
   `/usr/local/sbin/kernite-mail-backup.py` (`0750 root:root`), plus
   `deploy/kernite-mail-backup.service` and `deploy/kernite-mail-backup.timer`.
3. Enable and test:
   ```sh
   systemctl daemon-reload
   systemctl enable --now kernite-mail-backup.timer
   systemctl start kernite-mail-backup.service
   python3 /usr/local/sbin/kernite-mail-backup.py verify-s3
   ```

## 7. Disaster Recovery & Safe Queue Restore

From an S3 backup:
```sh
python3 /usr/local/sbin/kernite-mail-backup.py restore --out-dir /tmp/km-restore
sudo -u kernite-mail /opt/kernite-mail/kernite-mail restore /tmp/km-restore/data \
  --quarantine-pending --data-dir /var/lib/kernite-mail
```

`--quarantine-pending` moves due `queued`/`leased` items (`next_try_sec <= now`)
to `quarantined` so messages that were already delivered after the snapshot was
taken are never resent automatically. Future `scheduled_at` items stay intact.
Inspect quarantined items with `kernite-mail queue list` and release any
confirmed-unsent item with `kernite-mail queue release <item_id>`.

To bootstrap without S3 from stored DKIM keys and API key JSON files:
```sh
# Copy <domain>_rsa.pem (and optional <domain>_ed.seed) to /var/lib/kernite-mail/keys/
kernite-mail domain add example.org --bounce-domain bounce.example.org --no-inbound --reuse-keys --data-dir /var/lib/kernite-mail
kernite-mail key import app-send send_only example.org 120 --key-file /etc/kernite-mail/keys/app-send.json --data-dir /var/lib/kernite-mail
```

When rehearsing recovery in an isolated environment, pass `--no-outbound` and
`--smtp-outbound-port 9` so no emails can leave the test instance.
