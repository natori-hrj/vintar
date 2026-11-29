#!/usr/bin/env bash
# Scan a complete Git history, or an extracted candidate tree supplied as DIR.
set -euo pipefail
umask 077

die() { printf 'Secret scan failed: %s\n' "$*" >&2; exit 2; }
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || die 'requires Linux amd64'
export GIT_NO_REPLACE_OBJECTS=1 GIT_NO_LAZY_FETCH=1
case $# in
    0)
        [[ $(git rev-parse --is-shallow-repository) == false ]] ||
            die 'requires a complete Git checkout'
        target=$(git rev-parse --show-toplevel)
        mode=(git '--log-opts=--all --reflog --full-history -m --no-ext-diff --no-textconv')
        scope='Git history'
        ;;
    1)
        [[ -d $1 ]] || die 'candidate directory does not exist'
        target=$(cd -- "$1" && pwd -P)
        mode=(dir)
        scope='candidate contents'
        ;;
    *) die 'usage: scan_git_history.sh [DIR]' ;;
esac

version=8.30.1
name="gitleaks_${version}_linux_x64.tar.gz"
checksum=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
scratch=$(mktemp -d "${TMPDIR:-/tmp}/vintar-gitleaks.XXXXXXXX")
cache_stage=
cleanup() {
    rm -rf -- "$scratch"
    if [[ -n $cache_stage ]]; then
        rm -f -- "$cache_stage"
    fi
}
trap cleanup EXIT
archive=${VINTAR_GITLEAKS_ARCHIVE:-${XDG_CACHE_HOME:-$HOME/.cache}/vintar/gitleaks/$name}
downloaded=false
if [[ -n ${VINTAR_GITLEAKS_ARCHIVE:-} || -e $archive ]]; then
    [[ -f $archive ]] || die 'expected a pinned Gitleaks archive'
    cp -- "$archive" "$scratch/$name"
else
    curl --disable --fail --silent --show-error --location --proto '=https' \
        --proto-redir '=https' --max-time 60 --max-filesize 16777216 \
        --output "$scratch/$name" \
        "https://github.com/gitleaks/gitleaks/releases/download/v$version/$name"
    downloaded=true
fi
(
    cd -- "$scratch"
    printf '%s  %s\n' "$checksum" "$name" | sha256sum --check --strict --status
) || die 'Gitleaks archive SHA-256 mismatch'
if [[ $downloaded == true ]]; then
    mkdir -p -- "$(dirname -- "$archive")"
    cache_stage=$(mktemp "$archive.XXXXXXXX")
    cp -- "$scratch/$name" "$cache_stage"
    mv -fT -- "$cache_stage" "$archive"
    cache_stage=
fi
tar -xOzf "$scratch/$name" -- gitleaks >"$scratch/gitleaks"
chmod 700 "$scratch/gitleaks"

printf '[extend]\nuseDefault = true\n' >"$scratch/config.toml"
: >"$scratch/empty.ignore"
# Report only Git commit IDs, line numbers and pinned rule IDs. Paths can
# themselves contain credentials and are intentionally omitted.
cat >"$scratch/locations.tmpl" <<'EOF'
{{ range . }}{{ printf "commit=%q line=%d rule=%q\n" .Commit .StartLine .RuleID }}{{ end }}
EOF
status=0
"$scratch/gitleaks" "${mode[@]}" --redact=100 --ignore-gitleaks-allow \
    --gitleaks-ignore-path "$scratch/empty.ignore" --config "$scratch/config.toml" \
    --exit-code 42 --report-format template --report-template "$scratch/locations.tmpl" \
    --report-path "$scratch/locations.txt" -- "$target" >/dev/null 2>&1 || status=$?
case $status in
    0) printf 'Gitleaks %s found no secrets in %s.\n' "$version" "$scope" ;;
    42)
        [[ -s $scratch/locations.txt ]] || die 'scanner returned no finding locations'
        printf 'Gitleaks detected a possible secret in %s. Revoke or rotate any real credential and use an environment variable or CI secret store.\n' "$scope" >&2
        cat -- "$scratch/locations.txt" >&2
        exit 42
        ;;
    *) die "Gitleaks exited unexpectedly with code $status" ;;
esac
