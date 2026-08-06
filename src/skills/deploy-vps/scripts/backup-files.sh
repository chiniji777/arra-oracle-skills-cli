#!/usr/bin/env bash
# File snapshot template: unique tar archive + locked R2 copy. Never mirrors source deletion remotely.
set -euo pipefail
umask 077

# === EDIT THESE ===
SOURCE="/opt/apps/myapp/uploads"
SVC="myapp"
R2_BUCKET="myapp-backups"
R2_PREFIX="files"
LOCAL_RETAIN_DAYS=14
# ==================

RCLONE_CONFIG=/root/.config/rclone/rclone.conf
BACKUP_DIR="/var/backups/${SVC}/files"
STAMP=$(date -u +%Y-%m-%dT%H%M%SZ)
ARCHIVE="${BACKUP_DIR}/${SVC}-files-${STAMP}.tar.gz"
REMOTE_DIR="r2:${R2_BUCKET}/${R2_PREFIX}"
BASE=$(basename "$ARCHIVE")

exec 9>"/run/lock/${SVC}-files-backup.lock"
flock -n 9 || { echo "$(date -Iseconds) BACKUP FAIL: another run is active" >&2; exit 1; }
[ -d "$SOURCE" ] || { echo "$(date -Iseconds) BACKUP FAIL: source directory missing" >&2; exit 1; }
[ -f "$RCLONE_CONFIG" ] || { echo "$(date -Iseconds) BACKUP FAIL: missing $RCLONE_CONFIG" >&2; exit 1; }
command -v rclone >/dev/null || { echo "$(date -Iseconds) BACKUP FAIL: rclone missing" >&2; exit 1; }

mkdir -p "$BACKUP_DIR"
tar -C "$(dirname "$SOURCE")" -czf "$ARCHIVE" "$(basename "$SOURCE")"
tar -tzf "$ARCHIVE" >/dev/null

rclone copyto "$ARCHIVE" "${REMOTE_DIR}/${BASE}" --s3-no-check-bucket --quiet
rclone lsf "$REMOTE_DIR" --files-only --s3-no-check-bucket | grep -Fxq "$BASE" || {
  echo "$(date -Iseconds) BACKUP FAIL: remote object verification failed" >&2
  exit 1
}

install -d -m 0700 /var/lib/vps-security
printf '%s %s\n' "$(date -Iseconds)" "${REMOTE_DIR}/${BASE}" > "/var/lib/vps-security/last-offsite-backup-${SVC}"
chmod 0600 "/var/lib/vps-security/last-offsite-backup-${SVC}"

find "$BACKUP_DIR" -type f -name "${SVC}-files-*.tar.gz" -mtime "+${LOCAL_RETAIN_DAYS}" -delete
SIZE=$(du -h "$ARCHIVE" | awk '{print $1}')
echo "$(date -Iseconds) backup OK: $BASE ($SIZE), archive and remote object verified"
