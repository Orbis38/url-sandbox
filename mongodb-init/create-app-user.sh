#!/bin/bash
# Sourced by the mongo image's entrypoint once, when the database volume is first created
# ("${mongo[@]}" is its shell, already authenticated as the root account). The application
# gets its own account with readWrite on the urlsandbox database only; the root account is
# kept for administration. Existing volumes: scripts/migrate_db_credentials.sh.
set -e
app_password="$(cat /run/secrets/mongo_app_password)"
# scripts/init_secrets.py generates URL-safe tokens; anything else is refused rather than quoted
if ! [[ "$app_password" =~ ^[A-Za-z0-9_-]{32,}$ ]]; then
    echo "create-app-user: /run/secrets/mongo_app_password is missing or malformed" >&2
    exit 1
fi
# the password travels on stdin, never on a command line
"${mongo[@]}" admin <<EOJS
const app = db.getSiblingDB("urlsandbox");
if (!app.getUser("urlsandbox_app")) {
    app.createUser({user: "urlsandbox_app", pwd: "${app_password}",
                    roles: [{role: "readWrite", db: "urlsandbox"}]});
}
EOJS
