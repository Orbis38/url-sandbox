#!/bin/bash
# Bring an existing MongoDB volume to the credentials in .secrets/ (scripts/init_secrets.py):
#   - administration account `urlsandbox_admin` with .secrets/mongo-root-password
#   - application account `urlsandbox_app` (readWrite on urlsandbox) with .secrets/mongo-app-password
#   - the former root account published in the source (changeme_…) is removed
# Idempotent: on a volume that already uses the new accounts it only re-applies the app password.
# A new volume does not need it (mongodb-init/ creates the accounts).
#
# usage: scripts/migrate_db_credentials.sh docker-compose-dev.yml
# The former root credentials can be overridden with LEGACY_MONGO_ROOT_USER / LEGACY_MONGO_ROOT_PASSWORD,
# the secrets folder with URL_SANDBOX_SECRETS_DIR (default: .secrets of this repository).
set -euo pipefail

compose_file="${1:-docker-compose-dev.yml}"
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"
secrets_dir="${URL_SANDBOX_SECRETS_DIR:-$root_dir/.secrets}"

compose() {
	if docker compose version &>/dev/null; then docker compose -f "$compose_file" "$@"; else docker-compose -f "$compose_file" "$@"; fi
}

secret() {
	local value
	value="$(tr -d '\n' < "$secrets_dir/$1")"
	if ! [[ "$value" =~ ^[A-Za-z0-9_-]{32,}$ ]]; then
		echo "Missing or malformed .secrets/$1; run: python3 scripts/init_secrets.py" >&2
		exit 1
	fi
	printf '%s' "$value"
}

root_password="$(secret mongo-root-password)"
app_password="$(secret mongo-app-password)"
legacy_user="${LEGACY_MONGO_ROOT_USER:-changeme_9620eh26sfvka017fx}"
legacy_password="${LEGACY_MONGO_ROOT_PASSWORD:-changeme_0cx821ncf7qg17ahx3}"

compose up -d mongodb >/dev/null
for _ in $(seq 1 60); do
	if compose exec -T mongodb mongosh --quiet --norc --eval 'db.adminCommand({ping: 1}).ok' 2>/dev/null | grep -q 1; then
		break
	fi
	sleep 1
done

# Credentials travel on stdin (JSON-quoted), never on a command line.
json() { python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"; }

# run as a file (not the REPL) so that any failure ends the script with an error; the file is
# private to the container and removed at once
compose exec -T mongodb sh -c 'umask 077; cat > /tmp/migrate.js && mongosh --quiet --norc --file /tmp/migrate.js; status=$?; rm -f /tmp/migrate.js; exit $status' <<EOJS
const admin = db.getSiblingDB('admin');
const rootPassword = $(json "$root_password");
const appPassword = $(json "$app_password");
const legacyUser = $(json "$legacy_user");
const legacyPassword = $(json "$legacy_password");
function login(user, pwd) {
    try { admin.auth(user, pwd); return true; } catch (e) { return false; }
}
// on a brand-new volume the image may still be creating its accounts: allow it a minute
let newOk = false, legacyOk = false;
for (let attempt = 0; attempt < 60 && !newOk && !legacyOk; attempt++) {
    newOk = login('urlsandbox_admin', rootPassword);
    legacyOk = !newOk && login(legacyUser, legacyPassword);
    if (!newOk && !legacyOk) { sleep(1000); }
}
if (newOk) {
    print('Administration account already in place');
} else if (legacyOk) {
    admin.createUser({user: 'urlsandbox_admin', pwd: rootPassword, roles: [{role: 'root', db: 'admin'}]});
    admin.logout();
    if (!login('urlsandbox_admin', rootPassword)) { throw new Error('new administration account does not authenticate'); }
    print('Created the administration account');
} else {
    throw new Error('Neither the new nor the former root credentials authenticate; nothing changed');
}
const app = db.getSiblingDB('urlsandbox');
if (app.getUser('urlsandbox_app')) {
    app.updateUser('urlsandbox_app', {pwd: appPassword, roles: [{role: 'readWrite', db: 'urlsandbox'}]});
    print('Application account password applied');
} else {
    app.createUser({user: 'urlsandbox_app', pwd: appPassword, roles: [{role: 'readWrite', db: 'urlsandbox'}]});
    print('Created the application account');
}
if (legacyUser !== 'urlsandbox_admin' && admin.getUser(legacyUser)) {
    admin.dropUser(legacyUser);
    print('Removed the former root account');
}
EOJS
