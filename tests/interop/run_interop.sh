#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
KM_BIN="$(cd ../.. && pwd)/build/kernite-mail"
KM_BIN="$KM_BIN" go test -v -count=1 ./...
