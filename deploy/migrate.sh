#!/usr/bin/env bash
# Exécuté par srv-deploy dans la nouvelle release, AVANT la bascule de "current",
# avec les variables de /srv/<app>/backend/shared/.env déjà chargées.
# En cas d'échec, la version en cours reste active.
set -euo pipefail

APP_NAME="$(pwd | cut -d/ -f3)"          # /srv/<app>/backend/releases/<release>
BK="/srv/${APP_NAME}/backups"
TS="$(date -u +%Y%m%d-%H%M%S)"

# Sauvegarde de la base avant migration (10 dernières conservées)
MYSQL_PWD="$DB_PASSWORD" mariadb-dump -h "$DB_HOST" -P "$DB_PORT" -u "$DB_USER" \
  --single-transaction --routines "$DB_NAME" | gzip > "${BK}/pre-migrate-${TS}.sql.gz"
ls -1t "${BK}"/pre-migrate-*.sql.gz | tail -n +11 | xargs -r rm -f

./.venv/bin/python manage.py migrate --noinput
