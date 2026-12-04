#!/usr/bin/env bash
set -euo pipefail
umask 077

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
[[ -d dist ]]

mapfile -t debs < <(find dist -maxdepth 1 -type f -name 'vintar_*_Linux-*.deb' -print | sort)
mapfile -t rpms < <(find dist -maxdepth 1 -type f -name 'vintar_*_Linux-*.rpm' -print | sort)
[[ ${#debs[@]} -eq 2 && ${#rpms[@]} -eq 2 ]]
[[ ${debs[0]} == *Linux-64bit.deb && ${debs[1]} == *Linux-ARM64.deb ]]
[[ ${rpms[0]} == *Linux-64bit.rpm && ${rpms[1]} == *Linux-ARM64.rpm ]]

(
  cd dist
  checksum=$(find . -maxdepth 1 -type f -name 'vintar_*_checksums.txt' -print -quit)
  [[ -n $checksum ]]
  sha256sum --check "$checksum" --strict
)

root=$(mktemp -d "${TMPDIR:-/tmp}/vintar-release-packages.XXXXXXXX")
trap 'rm -rf -- "$root"' EXIT
(
  cd "$root"
  ar x "$OLDPWD/${debs[0]}"
  tar -xzf data.tar.gz
  [[ -x usr/bin/vintar ]]
  [[ $(usr/bin/vintar version) == "Vintar v"* ]]
  [[ -f usr/share/doc/vintar/LICENSE && -f usr/share/doc/vintar/hostname_tables.LICENSE && -f usr/share/doc/vintar/README.md ]]
)

for package in "${rpms[@]}"; do
  [[ $(od -An -tx1 -N4 "$package" | tr -d ' \n') == edabeedb ]]
done

printf 'Release package tests passed: two deb and two rpm artifacts.\n'
