#!/usr/bin/env bash
set -euo pipefail
umask 077

die() { printf 'Release tag check: %s\n' "$*" >&2; exit 1; }

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
tag=${1:-}
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'expected a final semantic version tag such as v0.8.0'

head=$(git rev-parse --verify HEAD)
tag_commit=$(git rev-parse --verify "$tag^{commit}")
[[ $head == "$tag_commit" ]] || die 'tag does not point at HEAD'
[[ $(git cat-file -t "$tag") == tag ]] || die 'release tag must be annotated'

version=${tag#v}
grep -Eq "^## \\[$version\\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md ||
  die 'CHANGELOG does not contain a dated release heading for the tag'

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/vintar-release-tag.XXXXXXXX")
trap 'rm -rf -- "$tmpdir"' EXIT
CGO_ENABLED=0 go build -trimpath -buildvcs=true -o "$tmpdir/vintar" ./cmd/vintar
[[ $("$tmpdir/vintar" version) == "Vintar $tag" ]] || die 'binary version does not match the tag'

build_info=$(go version -m "$tmpdir/vintar")
grep -Fq $'build\tCGO_ENABLED=0' <<<"$build_info" || die 'release candidate enabled CGO'
grep -Fq $'build\tvcs.revision='"$head" <<<"$build_info" || die 'binary revision does not match HEAD'
grep -Fq $'build\tvcs.modified=false' <<<"$build_info" || die 'release candidate is dirty'

printf 'Release tag check passed: %s at %s\n' "$tag" "$head"
