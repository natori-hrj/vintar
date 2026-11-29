#!/usr/bin/env bash
# Runs the existing Go-native acceptance against a clean, pinned source checkout.
set -euo pipefail

die() { printf 'Native acceptance: %s\n' "$*" >&2; exit 1; }
[[ $# == 2 ]] || die 'usage: native-acceptance.sh SOURCE RUNNER_TEMP'
source_sha=${VINTAR_SOURCE_SHA:?expected an exact source SHA}
target=${VINTAR_NATIVE_TARGET:?expected a native target}
[[ $source_sha =~ ^[0-9a-f]{40}$ ]] || die 'invalid source SHA'
temp=$(cd -- "$2" && pwd -P)
cd -- "$1"
source_dir=$(pwd -P)
case "$temp/" in "$source_dir/"*) die 'temporary files must stay outside the source checkout' ;; esac
check_source() {
    local head status
    head=$(git rev-parse HEAD) || die 'could not read source revision'
    status=$(git status --porcelain=v1 --untracked-files=all) || die 'could not check source status'
    [[ $head == "$source_sha" && -z $status ]] ||
        die 'source checkout is dirty or does not match the accepted SHA'
}
check_source

export GOENV=off GOTOOLCHAIN=local GOWORK=off GOTELEMETRY=off GOFLAGS=-mod=readonly GOAUTH=off
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOVCS='*:off' CGO_ENABLED=0
unset GOOS GOARCH GOPRIVATE GONOPROXY GONOSUMDB GOINSECURE GOCACHEPROG
uname -srm
go version
[[ $(go env GOVERSION) == go1.27.4 &&
    "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" == "$target" &&
    "$(go env GOOS)/$(go env GOARCH)" == "$target" ]] ||
    die "Go host or build target does not match $target"
printf 'Native target: %s; source: %s; tree: %s\n' "$target" "$source_sha" "$(git rev-parse 'HEAD^{tree}')"

go mod download
go mod verify
scratch=$(mktemp -d "$temp/vintar-native.XXXXXXXX")
binary="$scratch/vintar"
if [[ $target == windows/* ]]; then
    binary="$binary.exe"
fi
go build -trimpath -buildvcs=true -o "$binary" ./cmd/vintar
go version -m "$binary" | tee "$scratch/buildinfo.txt"
for setting in "vcs.revision=$source_sha" 'vcs.modified=false' 'CGO_ENABLED=0' \
    "GOOS=${target%/*}" "GOARCH=${target#*/}"; do
    grep -Fxq $'\tbuild\t'"$setting" "$scratch/buildinfo.txt" ||
        die "binary metadata is missing $setting"
done
if command -v sha256sum >/dev/null; then
    sha256sum "$binary"
else
    shasum -a 256 "$binary"
fi

export VINTAR_TEST_BINARY="$binary"
if [[ $target == windows/* ]]; then
    VINTAR_TEST_BINARY=$(cygpath -am "$binary")
fi
for command in inventory-post-json review-post-json review-draft completion; do
    "$binary" "$command" --help | grep -E '^Usage: vintar '"$command"'([[:space:]]|$)'
done

tests=(
    version root-help http-help send-help discover-help manual-completion
    http-single-local-request discover-offline discover-limits review-draft-offline offline-artifact-schemas
    filesystem-workspace-alias filesystem-concurrent-publication filesystem-unsafe-paths
    verify-unavailable sqli-unavailable materialize-case-unavailable materialize-post-json-case-unavailable
)
pattern=$(IFS='|'; printf '%s' "${tests[*]}")
go test -count=1 -v ./internal/acceptance -run "^TestProductBinary$/^($pattern)$" |
    tee "$scratch/product-tests.log"
for name in "${tests[@]}" filesystem-unsafe-paths/internal-directory-link; do
    if grep -Fq -- "--- SKIP: TestProductBinary/$name (" "$scratch/product-tests.log"; then
        die "required case skipped: $name; see the runner diagnostic"
    fi
    grep -Fq -- "--- PASS: TestProductBinary/$name (" "$scratch/product-tests.log" ||
        die "required case was not observed: $name"
done

go test -count=1 -v ./internal/cli \
    -run '^(TestCancelledRun|TestOfflineCancellationAfterStaging)$' |
    tee "$scratch/boundary-tests.log"
for name in TestCancelledRun TestOfflineCancellationAfterStaging; do
    grep -Fq -- "--- PASS: $name (" "$scratch/boundary-tests.log" ||
        die "required case was not observed: $name"
done
redaction_cases=(invalid_flag missing_required_flag invalid_header userinfo)
pattern=$(IFS='|'; printf '%s' "${redaction_cases[*]}")
go test -count=1 -v ./internal/cli \
    -run "^TestRunFailuresAreClassifiedAndRedacted$/^($pattern)$" |
    tee "$scratch/redaction-tests.log"
for name in "${redaction_cases[@]}"; do
    grep -Fq -- "--- PASS: TestRunFailuresAreClassifiedAndRedacted/$name (" "$scratch/redaction-tests.log" ||
        die "required redaction case was not observed: $name"
done
check_source
printf 'Native acceptance passed: %s at %s\n' "$target" "$source_sha"
