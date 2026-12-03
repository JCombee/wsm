#!/bin/sh
# The control room's PostgreSQL (ADR 0023), from the binaries in Paperclip's
# package. It creates the cluster once, with scram passwords: the password
# comes from the environment (a Podman secret) and reaches initdb through a
# file on the container's tmpfs, never argv. The server listens on the pod's
# loopback only; its socket goes to the tmpfs as well.
set -eu
bin=/opt/paperclip/lib/node_modules/paperclipai/node_modules/@embedded-postgres/linux-x64/native/bin
data=/pgdata/data
if [ ! -s "$data/PG_VERSION" ]; then
	# A cluster without PG_VERSION was never finished: start over.
	rm -rf "$data"
	umask 077
	printf '%s' "$POSTGRES_PASSWORD" >/tmp/pw
	if ! "$bin/initdb" -D "$data" -U paperclip -A scram-sha-256 --pwfile=/tmp/pw -E UTF8 --locale=C >/tmp/initdb.log 2>&1; then
		rm -f /tmp/pw
		cat /tmp/initdb.log >&2
		exit 1
	fi
	rm -f /tmp/pw
fi
unset POSTGRES_PASSWORD
exec "$bin/postgres" -D "$data" -c listen_addresses=127.0.0.1 -c port=5432 -c unix_socket_directories=/tmp
