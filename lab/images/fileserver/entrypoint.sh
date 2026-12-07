#!/bin/sh
set -eu

echo "ops:${OPS_PASSWORD:?OPS_PASSWORD not set}" | chpasswd 2>/dev/null

# Credential left behind by an admin: the pivot into the secure zone.
printf '%s:5432:bank:%s:%s\n' "$DB_HOST" "$DB_APP_USER" "$DB_APP_PASSWORD" > /home/ops/.pgpass
chown ops:ops /home/ops/.pgpass
chmod 600 /home/ops/.pgpass

ssh-keygen -A >/dev/null
httpd -p 8080 -h /srv/share
exec /usr/sbin/sshd -D -e
