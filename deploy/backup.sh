#!/usr/bin/env bash
set -euo pipefail
: "${DB_PASSWORD:?Set DB_PASSWORD first}"
output=${1:-vulnlens-$(date -u +%Y%m%dT%H%M%SZ).sql}
umask 077
tmp=$(mktemp "${output}.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT
MYSQL_PWD=$DB_PASSWORD mysqldump --single-transaction --no-tablespaces \
  --set-gtid-purged=OFF --host="${DB_HOST:-127.0.0.1}" --port="${DB_PORT:-3306}" \
  --user="${DB_USER:-vulnlens}" "${DB_NAME:-vulnlens}" > "$tmp"
mv -n -- "$tmp" "$output"
test ! -e "$tmp" || { echo "Backup path already exists." >&2; exit 1; }
printf '%s\n' "$output"
