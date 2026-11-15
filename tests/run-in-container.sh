#!/bin/sh
# tests/ci.sh in einem frischen Container debian:$SUITE
# (Standard trixie; die CI setzt SUITE je unterstützter Debian-Version).
set -eu
SUITE=${SUITE:-trixie}
cd "$(dirname "$0")/.."
# HAVORA_CORE_SRC: Klon von freehold-core (havora.safefs für die Tests),
# wird schreibgeschützt eingebunden
if [ -n "${HAVORA_CORE_SRC:-}" ]; then
	exec podman run --rm -v "$PWD:/src:ro,Z" -v "$HAVORA_CORE_SRC:/core:ro,Z" -e HAVORA_CORE_SRC=/core \
		"docker.io/library/debian:$SUITE" sh /src/tests/ci.sh /src
fi
exec podman run --rm -v "$PWD:/src:ro,Z" "docker.io/library/debian:$SUITE" sh /src/tests/ci.sh /src
