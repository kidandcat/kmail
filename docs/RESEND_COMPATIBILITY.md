# Resend API Compatibility

`kernite-mail` implements the transactional subset of the Resend HTTP API so
existing HTTP clients and `resend-go/v2` (`RESEND_BASE_URL`) can switch by
changing only the base URL and API key.

## Endpoints

| Endpoint | Auth Scope | Supported | Notes / Differences |
|---|---|---|---|
| `POST /emails` | `send_only` or `full_access` | Yes | Supports `from`, `to`, `cc`, `bcc`, `reply_to` (string or array), `subject`, `text`, `html`, custom `headers`, `attachments` (base64 **or** `resend-go/v2` JSON `[]int` byte array), `scheduled_at` (ISO 8601), `Idempotency-Key` (24 h cache, `409` on payload mismatch). `tags` are accepted and ignored. |
| `POST /emails/batch` | `send_only` or `full_access` | Yes | Up to 100 emails. Supports `x-batch-validation: strict\|permissive` (`strict` dry-runs every item before writing any `.eml` or DB row) and `Idempotency-Key`. |
| `POST /emails/{id}/cancel` | `full_access` | Yes | Cancels emails currently in `scheduled` state (removes `.eml` and queued rows, sets `last_event: "canceled"`). Returns `422` otherwise. |
| `GET /emails` | `full_access` | Yes | Lists outbound email metadata objects. |
| `GET /emails/{id}` | `full_access` | Yes | Returns email metadata with current `last_event` (`scheduled`, `queued`, `delivered`, `bounced`, `canceled`). Does not return a full event timeline array. |
| `GET /emails/receiving` | `full_access` | Yes | Paginated with `limit` (1–100) and `after`. |
| `GET /emails/receiving/{id}` | `full_access` | Yes | Returns metadata, parsed `text`/`html`, and attachments with expiring HMAC-signed `download_url` and `url`. |
| `GET /emails/receiving/{id}/attachments` | `full_access` | Yes | Lists attachments with expiring HMAC-signed `download_url` and `url`. |
| `GET /emails/receiving/{id}/attachments/{att_id}` | `full_access` | Yes | Returns a single attachment object with signed URLs. |
| `GET /attachments/download/{att_id}?expires=&sig=` | Signed HMAC | Yes | Unauthenticated expiring download endpoint (serves `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'`). |
| `GET /domains` | `full_access` | Yes | Includes `bounce_domain`, `inbound_enabled`, and `status` (`pending` or `verified`). |
| `POST /domains` | `full_access` | Yes | Accepts optional `bounce_domain` (defaults to `bounce.<name>`) and `inbound_enabled` (defaults to `false`). Generates per-domain RSA-2048 (`rsa1`) and Ed25519 (`ed1`) DKIM keys. |
| `POST /domains/{id}/verify` | `full_access` | Yes | Performs live DNS checks (server `A`, `PTR`, bounce `MX`/`SPF`, DKIM keys, root `MX`/`SPF`/`DMARC` conflict checks). Returns `422` if `--server-ipv4` / `KM_SERVER_IPV4` is not configured. |
| `GET /health` | None | Yes | Returns `{"status":"ok"}`. |
| `GET /metrics` | None | Yes | Prometheus text exposition counters. |

## `scheduled_at` Behavior

- Accepts ISO 8601 timestamps with `Z` or `+/-HH:MM` offset and optional
  fractional seconds (e.g. `2026-12-31T08:30:00Z`, `2026-12-31T09:30:00+01:00`).
- Rejects malformed timestamps, timestamps more than 60 seconds in the past, or
  timestamps more than 30 days in the future with HTTP `422` (never sends
  immediately on invalid input).

## Webhooks (Svix-Compatible)

- Events emitted: `email.received`, `email.delivered`, `email.bounced` (includes
  `data.bounce.{type, subType, message}`).
- Signed headers: `svix-id`, `svix-timestamp`, and
  `svix-signature: v1,<base64(HMAC-SHA256(base64_decode(strip("whsec_")), id + "." + ts + "." + body))>`.
- Outbound webhook dispatcher enforces an SSRF blocklist (loopback unless
  `--allow-loopback-webhooks`, RFC1918, `100.64.0.0/10`, link-local/metadata
  `169.254.0.0/16`, multicast, ULA, and IPv4-mapped IPv6 equivalents) and pins
  the resolved IP for both HTTP and HTTPS to prevent DNS-rebinding TOCTOU.
