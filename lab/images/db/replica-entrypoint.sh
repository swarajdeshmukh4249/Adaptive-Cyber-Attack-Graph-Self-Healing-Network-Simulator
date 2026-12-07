#!/bin/sh
# Hot-standby replica: clone the primary once, then stream WAL from it.
# Promoted to primary by the controller during failover (Phase 5).
set -eu

if [ ! -s "$PGDATA/PG_VERSION" ]; then
  until pg_isready -q -h "$PRIMARY_HOST" -U postgres; do
    echo "replica: waiting for primary $PRIMARY_HOST"; sleep 2
  done
  PGPASSWORD="$REPLICATION_PASSWORD" pg_basebackup \
    -h "$PRIMARY_HOST" -U replicator -D "$PGDATA" -X stream -R -P
  chmod 700 "$PGDATA"
  echo "replica: base backup done"
fi

exec postgres
