#!/bin/sh
# Lint, Tests, Paketbau und Installationstest in Debian (als root, verändert
# das System: nur in einem Wegwerf-Container). Aufruf aus
# tests/run-in-container.sh (podman) oder direkt im CI-Container.
# $1: Quellverzeichnis (Standard: dieses Repo)
set -eu
src=$(cd "${1:-$(dirname "$0")/..}" && pwd)
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
	build-essential shellcheck pyflakes3 gitleaks python3-pytest python3-jinja2 python3-jsonschema \
	python3-yaml debhelper devscripts lintian fakeroot openssl poppler-utils nodejs postgresql >/dev/null
cp -a "$src" /build && cd /build
sh tests/lint.sh
# Triggerfunktion gegen ein echtes PostgreSQL: Wegwerf-Cluster nur über TCP
# (in manchen Containern, z. B. podman auf pvebuild, sind Unix-Sockets
# nicht erlaubt), Anmeldung trust
for pgbin in /usr/lib/postgresql/*/bin; do :; done
install -d -o postgres -g postgres /tmp/pgtest
su postgres -s /bin/sh -c "$pgbin/initdb -A trust -D /tmp/pgtest/data >/dev/null && \
	$pgbin/pg_ctl -s -w -D /tmp/pgtest/data -l /tmp/pgtest/log -o \"-c listen_addresses=127.0.0.1 -p 5439 -c unix_socket_directories=''\" start"
PGHOST=127.0.0.1 PGPORT=5439 PGUSER=postgres PGDATABASE=postgres python3 -m pytest -q -p no:cacheprovider tests
su postgres -s /bin/sh -c "$pgbin/pg_ctl -s -D /tmp/pgtest/data stop"
dpkg-buildpackage -us -uc -b >/dev/null
lintian --fail-on error,warning ../havora-sign_*.deb
# Nur havora-testing: das Feld muss im Binärpaket stehen (freehold-ci publish)
test "$(dpkg-deb -f ../havora-sign_*.deb Havora-Channel)" = testing
# Platzhalter für die Havora-Pakete (eigene Repos) und podman (der
# Installationstest startet keinen Container). Version ist die
# Mindestversion aus debian/control
for p in havora-core havora-identity havora-host havora-proxy havora-postgres havora-dms havora-pki podman; do
	v=$(sed -n "s/.*$p (>= \([^)]*\)).*/\1/p" debian/control | head -n1)
	mkdir -p /tmp/$p/DEBIAN
	printf "Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Test <test@example.org>\nDescription: Platzhalter\n" $p "${v:-0.0.0}" > /tmp/$p/DEBIAN/control
	dpkg-deb -b /tmp/$p /tmp/$p.deb >/dev/null
done
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y /tmp/havora-core.deb /tmp/havora-identity.deb \
	/tmp/havora-host.deb /tmp/havora-proxy.deb /tmp/havora-postgres.deb /tmp/havora-dms.deb /tmp/havora-pki.deb /tmp/podman.deb >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y ../havora-sign_*.deb >/dev/null
for f in module.yaml schema.json quadlet/havora-sign-documenso.container templates/documenso.env.j2 \
	templates/bridge.json.j2 templates/setup.json.j2 templates/proxy.caddy.j2 lib/sign_bridge.py \
	lib/documenso_setup.mjs lib/paperless_setup.py; do
	test -f "/usr/share/havora/modules/sign/$f"
done
for b in status setup bridge; do test -x "/usr/share/havora/modules/sign/bin/$b"; done
for u in havora-sign-bridge.service havora-sign-reconcile.service havora-sign-reconcile.timer \
	havora-sign-setup.service havora-sign-setup.timer; do
	test -f "/usr/lib/systemd/system/$u" || test -f "/lib/systemd/system/$u"
done
echo "Installationstest OK"
