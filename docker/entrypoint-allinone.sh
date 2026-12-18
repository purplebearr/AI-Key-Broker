#!/usr/bin/env bash
# Starts PostgreSQL, then the broker, in one container.
set -euo pipefail

PG_BIN="$(ls -d /usr/lib/postgresql/*/bin | sort -V | tail -1)"
export PATH="$PG_BIN:$PATH"

mkdir -p "$PGDATA" /var/run/postgresql
chown -R postgres:postgres "$PGDATA" /var/run/postgresql /data

if [ ! -s "$PGDATA/PG_VERSION" ]; then
  echo "initialising PostgreSQL in $PGDATA"
  su postgres -c "initdb -D '$PGDATA' --auth-local=trust --encoding=UTF8"
  echo "listen_addresses = ''" >> "$PGDATA/postgresql.conf"
  echo "unix_socket_directories = '/var/run/postgresql'" >> "$PGDATA/postgresql.conf"
  # Modest, safe-ish defaults for a small single-container deployment.
  {
    echo "shared_buffers = 256MB"
    echo "synchronous_commit = off"
    echo "max_connections = 50"
  } >> "$PGDATA/postgresql.conf"
fi

su postgres -c "pg_ctl -D '$PGDATA' -o '-c listen_addresses=' -w -t 60 start"

su postgres -c "psql -tAc \"SELECT 1 FROM pg_roles WHERE rolname='broker'\"" | grep -q 1 \
  || su postgres -c "createuser broker"
su postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='broker'\"" | grep -q 1 \
  || su postgres -c "createdb -O broker broker"

shutdown() {
  echo "stopping"
  [ -n "${APP_PID:-}" ] && kill -TERM "$APP_PID" 2>/dev/null || true
  wait "${APP_PID:-}" 2>/dev/null || true
  su postgres -c "pg_ctl -D '$PGDATA' -m fast -w stop" || true
  exit 0
}
trap shutdown TERM INT

exec_app() {
  exec uvicorn app.main:app --host 0.0.0.0 --port 8080 --loop uvloop --http httptools \
       --no-access-log --timeout-keep-alive 75
}
exec_app &
APP_PID=$!
wait "$APP_PID"
