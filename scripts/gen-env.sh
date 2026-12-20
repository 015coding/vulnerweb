#!/usr/bin/env bash
# Writes a fresh .env: new secrets, new stage proofs. Keeps BIND_ADDR/ports/API_PUBLIC_URL if already set.
set -euo pipefail
cd "$(dirname "$0")/.."
hex() { openssl rand -hex "$1"; }
num() { python3 -c "import secrets;print(''.join(str(secrets.randbelow(10)) for _ in range($1)))"; }
old() { [ -f .env ] && grep -E "^$1=" .env | cut -d= -f2- || true; }
BIND_ADDR="$(old BIND_ADDR)"; BIND_ADDR="${BIND_ADDR:-0.0.0.0}"
WEB_PORT="$(old WEB_PORT)"; WEB_PORT="${WEB_PORT:-10110}"
API_PORT="$(old API_PORT)"; API_PORT="${API_PORT:-10111}"
API_PUBLIC_URL="$(old API_PUBLIC_URL)"
cat > .env <<ENV
BIND_ADDR=$BIND_ADDR
WEB_PORT=$WEB_PORT
API_PORT=$API_PORT
API_PUBLIC_URL=$API_PUBLIC_URL
DB_PASSWORD=$(hex 16)
JWT_SECRET=$(hex 32)
BRANCH_CODE=HV-$(num 4)
# Stage proofs (random per reset). Do not read these before you attack.
BUILD_TOKEN=bld_$(hex 12)
OPS_ACCT=10$(num 10)
BADGE_ID=HV-STAFF-$(num 6)
SERVICE_TOKEN=$(hex 16)
VAULT_MANIFEST=vm-$(hex 6)
SEAL_TOKEN=SEAL-$(hex 16)
ENV
echo ".env regenerated"
