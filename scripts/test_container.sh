#!/usr/bin/env bash
set -euo pipefail
umask 077

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
root=$(mktemp -d "${TMPDIR:-/tmp}/vintar-container-test.XXXXXXXX")
image="vintar-container-test:local-$$"
cleanup() {
  docker image rm --force "$image" >/dev/null 2>&1 || true
  rm -rf -- "$root"
}
trap cleanup EXIT

mkdir -p -- "$root/linux/amd64" "$root/internal/authorization"
CGO_ENABLED=0 go build -trimpath -buildvcs=true -o "$root/linux/amd64/vintar" ./cmd/vintar
cp -- Dockerfile "$root/Dockerfile"
cp -- LICENSE "$root/LICENSE"
cp -- internal/authorization/hostname_tables.LICENSE "$root/internal/authorization/hostname_tables.LICENSE"
docker buildx build --load --platform linux/amd64 --tag "$image" "$root"

expected=$(go run ./cmd/vintar version)
actual=$(docker run --rm --network none --read-only "$image" version)
[[ $actual == "$expected" ]]

user=$(docker image inspect --format '{{.Config.User}}' "$image")
[[ $user == 65532:65532 ]]
entrypoint=$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image")
[[ $entrypoint == '["/usr/local/bin/vintar"]' ]]

printf 'Container image test passed: %s as %s.\n' "$actual" "$user"
