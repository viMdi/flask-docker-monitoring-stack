#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="$HOME/backups"
PROJECT_DIR="$HOME/projects/flask-docker-monitoring-stack"
OFFSITE_REMOTE="yandex-s3:silentping-backups-202/backups/"
FILENAME="silentping-$(date +%F-%H%M%S).sql.gz"

cd "$PROJECT_DIR"
mkdir -p "$BACKUP_DIR"

docker compose exec -T psqldatabases sh -c \
  'pg_dump --no-password --no-owner --no-privileges -U "$POSTGRES_USER" "$POSTGRES_DB"' \
  | gzip > "$BACKUP_DIR/$FILENAME"

if [ ! -s "$BACKUP_DIR/$FILENAME" ]; then
  echo "ERROR: backup is empty or missing: $BACKUP_DIR/$FILENAME" >&2
  exit 1
fi

SIZE=$(stat -c%s "$BACKUP_DIR/$FILENAME")
echo "OK: backup created, size=$SIZE bytes, path=$BACKUP_DIR/$FILENAME"

find "$BACKUP_DIR" -name 'silentping-*.sql.gz' -mtime +7 -delete
echo "OK: rotation done (deleted files older than 7 days)"

rclone copy "$BACKUP_DIR/" "$OFFSITE_REMOTE" --include "silentping-*.sql.gz"
echo "OK: offsite upload done -> $OFFSITE_REMOTE"
