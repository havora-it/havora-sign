#!/bin/sh
# Lint über das ganze Repo, damit neue Dateien nicht vergessen werden: jedes
# Shell-Skript (erkannt am Shebang) mit shellcheck, jede Python-Datei mit
# pyflakes3, Geheimnisse im Arbeitsbaum mit gitleaks. Läuft in der CI im
# Container (Pakete shellcheck, pyflakes3, gitleaks) und lokal genauso.
# Jinja-Vorlagen (*.j2) sind noch kein Shell/Python und bleiben außen vor.
set -eu
cd "$(dirname "$0")/.."
# Versteckte Verzeichnisse (.git, .ci mit geklontem bashclub-ci, Caches) nicht
files() { find . -name '.?*' -type d -prune -o -type f ! -name '*.j2' -print; }
# shellcheck disable=SC2016 # awk-Programme
sh_files=$(files | xargs awk 'FNR == 1 { if (/^#!.*[\/ ](ba|da)?sh( |$)/) print FILENAME; nextfile }')
# shellcheck disable=SC2016
py_files=$(files | xargs awk 'FNR == 1 { if (FILENAME ~ /\.py$/ || /^#!.*python3/) print FILENAME; nextfile }')
echo "shellcheck: $(echo "$sh_files" | wc -w) Dateien"
# shellcheck disable=SC2086 # Dateiliste
shellcheck $sh_files
if [ -n "$py_files" ]; then
	echo "pyflakes3: $(echo "$py_files" | wc -w) Dateien"
	# shellcheck disable=SC2086
	pyflakes3 $py_files
fi
# Caches (.pyc enthalten Testwerte im Klartext), .git und .ci (geklontes
# bashclub-ci) nicht prüfen
cfg=$(mktemp --suffix=.toml)
trap 'rm -f "$cfg"' EXIT
printf '[extend]\nuseDefault = true\n[allowlist]\npaths = ["__pycache__/", "[.]pytest_cache/", "(^|/)[.]git/", "(^|/)[.]ci/"]\n' >"$cfg"
gitleaks detect --no-git --redact --no-banner --log-level warn -v -c "$cfg" -s .
