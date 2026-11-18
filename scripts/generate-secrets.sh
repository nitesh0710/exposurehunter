#!/usr/bin/env bash
# Writes .env from .env.example with strong random secrets. Safe to re-run: refuses to overwrite.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] && { echo ".env already exists; not overwriting"; exit 1; }
rand() { python3 -c "import secrets;print(secrets.token_urlsafe($1))"; }
fernet() { python3 -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"; }
ADMIN_PW="$(rand 18)Aa1!"
sed -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(rand 24)|" \
    -e "s|^REDIS_PASSWORD=.*|REDIS_PASSWORD=$(rand 24)|" \
    -e "s|^SECRET_KEY=.*|SECRET_KEY=$(rand 48)|" \
    -e "s|^ENCRYPTION_KEY=.*|ENCRYPTION_KEY=$(fernet)|" \
    -e "s|^BOOTSTRAP_ADMIN_PASSWORD=.*|BOOTSTRAP_ADMIN_PASSWORD=$ADMIN_PW|" .env.example > .env
chmod 600 .env
echo "Wrote .env. First admin: $(grep ^BOOTSTRAP_ADMIN_EMAIL .env | cut -d= -f2) / $ADMIN_PW"
echo "Change BOOTSTRAP_ADMIN_EMAIL in .env first if needed, and change the password after first login."
