#!/bin/sh
set -eu
LEGO_BIN="${KM_LEGO_BIN:-/usr/bin/lego}"
LEGO_PATH="/etc/kernite-mail/lego"
TLS_DIR="/etc/kernite-mail/tls"
CERT_SRC="${LEGO_PATH}/certificates/${KM_HOSTNAME}.crt"
KEY_SRC="${LEGO_PATH}/certificates/${KM_HOSTNAME}.key"

if [ -n "${KM_ACME_WEBROOT:-}" ]; then
  HTTP_ARG="--http.webroot=${KM_ACME_WEBROOT}"
else
  HTTP_ARG="--http.port=${KM_ACME_HTTP_PORT:-:80}"
fi

if [ -f "${CERT_SRC}" ]; then
  "${LEGO_BIN}" --accept-tos --http "${HTTP_ARG}" --email "${KM_ACME_EMAIL}" --domains "${KM_HOSTNAME}" --path "${LEGO_PATH}" --pem renew --days 30
else
  "${LEGO_BIN}" --accept-tos --http "${HTTP_ARG}" --email "${KM_ACME_EMAIL}" --domains "${KM_HOSTNAME}" --path "${LEGO_PATH}" --pem run
fi

CHANGED=0
if ! cmp -s "${CERT_SRC}" "${TLS_DIR}/fullchain.pem" 2>/dev/null; then
  install -o root -g kernite-mail -m 0440 "${CERT_SRC}" "${TLS_DIR}/fullchain.pem"
  CHANGED=1
fi
if ! cmp -s "${KEY_SRC}" "${TLS_DIR}/privkey.pem" 2>/dev/null; then
  install -o root -g kernite-mail -m 0440 "${KEY_SRC}" "${TLS_DIR}/privkey.pem"
  CHANGED=1
fi
if [ "${CHANGED}" = "1" ]; then
  /bin/systemctl reload-or-try-restart kernite-mail.service || true
fi
