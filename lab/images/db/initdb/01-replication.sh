#!/bin/sh
# Runs once, on first start of the primary. Creates the streaming-replication
# login and allows it from the secure zone only.
set -eu

psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" <<SQL
CREATE ROLE replicator WITH REPLICATION LOGIN PASSWORD '${REPLICATION_PASSWORD}';
SQL

echo "host replication replicator 10.66.40.0/24 scram-sha-256" >> "$PGDATA/pg_hba.conf"
