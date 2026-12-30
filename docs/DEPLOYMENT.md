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
- Ports `80/tcp` and `443/tcp` are never permanently bound, so the host can
  share a reverse proxy or act as a standby node.

## 1. TLS Certificate Provisioning (`lego` DNS-01)

Using host-managed `lego` keeps ACME DNS credentials out of the internet-facing
port-25 daemon and leaves ports `80`/`443` free.

1. Install `lego` to `/usr/local/bin/lego`.
2. Create `/etc/kernite-mail/lego.env` (`0400 root:root`) with:
   - `KM_HOSTNAME=mail.example.com`
   - `KM_ACME_EMAIL=ops@example.com`
   - `KM_ACME_DNS_PROVIDER=<provider>` (any DNS provider supported by `lego`)
   - Provider-specific DNS API credentials.
3. Install `deploy/kernite-mail-cert.service` and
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
   mkdir -p /opt/kernite-mail /etc/kernite-mail /etc/kernite-mail/tls /var/lib/kernite-mail
   chown kernite-mail:kernite-mail /var/lib/kernite-mail
   chmod 0700 /var/lib/kernite-mail
   ```
2. Build on Linux `x86_64` (or emit C99 with `make linux-c` and compile on the
   target host):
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
`mail.example.com` (never plaintext HTTP across hosts, and without occupying
ports `80`/`443`).

Restrict firewall access strictly to the hosts that call the API:
- `22/tcp` (or your SSH port): operator access
- `25/tcp`: public (inbound SMTP / VERP bounces)
- `8443/tcp`: allow **only** trusted application server IPs (for example
  `198.51.100.20`, `203.0.113.30`) and your uptime monitor.

Monitor `https://mail.example.com:8443/health` (valid TLS + HTTP `200`).

## 4. Handling Link Failures (No Silent Email Loss)

When calling `kernite-mail` from another server over the network:

- **Interactive emails (login codes, magic links)**: use a short timeout (e.g.
  5 s) plus 1 retry with the same `Idempotency-Key` header (cached for 24 h).
  If still unreachable, surface an explicit error to the caller/UI and fire an
  alert — never drop silently.
- **Asynchronous / event-driven notifications**: enqueue outbound jobs in a
  durable local outbox on the calling application's own database with a
  deterministic `Idempotency-Key`, exponential backoff on network errors / `429`
  / `5xx`, and dead-letter alerting after retries are exhausted.

## 5. Domain Setup & Live DNS Audit

```sh
sudo -u kernite-mail /opt/kernite-mail/kernite-mail domain add example.org \
  --data-dir /var/lib/kernite-mail --bounce-domain bounce.example.org --no-inbound
sudo -u kernite-mail /opt/kernite-mail/kernite-mail dns example.org \
  --data-dir /var/lib/kernite-mail --hostname mail.example.com --server-ipv4 192.0.2.10
```

`dns` requires `--server-ipv4` (or `KM_SERVER_IPV4`) and queries published DNS
records, printing `[OK]`, `[ADD]`, `[KEEP]`, or `[CONFLICT]`:

- **Keep untouched** (when existing mail stays on another provider):
  - Root `example.org. MX`
  - Root `example.org. TXT` SPF (never add a second `v=spf1` TXT record)
  - Existing valid `_dmarc.example.org.` (ensure relaxed `aspf=r`, the RFC 7489 default)
  - Any existing `send.example.org.` records from a previous provider kept for rollback
- **Add**:
  - `PTR` (at your hosting provider): `192.0.2.10` -> `mail.example.com.`
  - `mail.example.com. 300 IN A 192.0.2.10`
  - `bounce.example.org. 300 IN MX 10 mail.example.com.`
  - `bounce.example.org. 300 IN TXT "v=spf1 ip4:192.0.2.10 -all"`
  - `rsa1._domainkey.example.org.` and `ed1._domainkey.example.org.` TXT records printed by `dns`
  - `_dmarc.example.org.` (only if none exists yet)

Enable `KM_OUTBOUND_IPV6=true` only after configuring IPv6 reverse DNS (for
example `2001:db8::10` -> `mail.example.com.`) and adding `ip6:` to the bounce
subdomain SPF record.

## 6. Verification & Rollback

1. Confirm `kernite-mail dns example.org --hostname mail.example.com --server-ipv4 192.0.2.10` reports `add=0 conflict=0`.
2. Call `POST https://mail.example.com:8443/domains/example.org/verify` with a `full_access` key; verify `"status":"verified"`.
3. Verify TLS on both ports:
   ```sh
   openssl s_client -connect mail.example.com:8443 -servername mail.example.com </dev/null
   openssl s_client -starttls smtp -connect mail.example.com:25 -servername mail.example.com </dev/null
   ```
4. Verify a canary email reaches an external mailbox with `spf=pass smtp.mailfrom=bounce.example.org`, `dkim=pass header.d=example.org` (`rsa1` and `ed1`), and `dmarc=pass`.
5. **Rollback**: point the calling application's base URL and API key back to your previous provider. Because root `MX`/`SPF`/`_dmarc` and any previous `send.<domain>` records were never modified, rollback requires zero DNS changes.

## 7. Backups

```sh
sudo -u kernite-mail /opt/kernite-mail/kernite-mail backup /path/to/backup --data-dir /var/lib/kernite-mail
sudo -u kernite-mail /opt/kernite-mail/kernite-mail restore /path/to/backup --data-dir /var/lib/kernite-mail
```
