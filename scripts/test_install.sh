#!/usr/bin/env bash
set -euo pipefail
umask 077

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
root=$(mktemp -d "${TMPDIR:-/tmp}/vintar-install-test.XXXXXXXX")
trap 'rm -rf -- "$root"' EXIT

tag=v9.8.7
version=${tag#v}
release="$root/releases/$tag"
payload="$root/payload"
mkdir -p -- "$release" "$payload"
printf '#!/bin/sh\nprintf "fixture-vintar\\n"\n' >"$payload/vintar"
chmod 0755 "$payload/vintar"
printf 'fixture readme\n' >"$payload/README.md"
printf 'fixture license\n' >"$payload/LICENSE"

archive="vintar_${version}_Linux-64bit.tar.gz"
tar -czf "$release/$archive" -C "$payload" vintar README.md LICENSE
digest=$(sha256sum "$release/$archive" | awk '{print $1}')
printf '%s  %s\n' "$digest" "$archive" >"$release/vintar_${version}_checksums.txt"

env VINTAR_RELEASE_BASE_URL="file://$root/releases" \
  VINTAR_ALLOW_INSECURE_TEST_URL=1 VINTAR_TEST_OS=Linux VINTAR_TEST_ARCH=x86_64 \
  sh contrib/install.sh -b "$root/bin" "$tag"
[[ $($root/bin/vintar) == fixture-vintar ]]

printf 'corruption\n' >>"$release/$archive"
if env VINTAR_RELEASE_BASE_URL="file://$root/releases" \
  VINTAR_ALLOW_INSECURE_TEST_URL=1 VINTAR_TEST_OS=Linux VINTAR_TEST_ARCH=x86_64 \
  sh contrib/install.sh -b "$root/rejected" "$tag" 2>"$root/rejection.log"; then
  printf 'installer accepted a corrupt archive\n' >&2
  exit 1
fi
[[ ! -e $root/rejected/vintar ]]
grep -Fq 'checksum verification failed' "$root/rejection.log"

printf 'Installer verification tests passed.\n'
