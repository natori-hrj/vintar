#!/usr/bin/env bash
# Verify that the pinned scanner fails closed and reports locations, not values.
set -euo pipefail
umask 077
scanner="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/scan_git_history.sh"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/vintar-gitleaks-test.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@example.invalid
export GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL

cd -- "$scratch"
git init -q --template=
git config commit.gpgSign false
git config core.hooksPath /dev/null
printf 'Ordinary fixture text\n' >fixture.txt
git add fixture.txt
git commit -qm clean
bash "$scanner"

# A synthetic value keeps this test independent of external services and
# avoids putting a credential-shaped literal in the repository.
token="ghp_$(od -An -N18 -tx1 /dev/urandom | tr -d '[:space:]')"
private_name="fixture-ghp_$(od -An -N18 -tx1 /dev/urandom | tr -d '[:space:]').txt"
printf '%s # gitleaks:allow\n' "$token" >"$private_name"
git add -- "$private_name"
git commit -qm synthetic
affected=$(git rev-parse HEAD)

check_finding() {
    local status=0 output
    output=$(bash "$scanner" "$@" 2>&1) || status=$?
    if [[ $status != 42 || $output == *"$token"* || $output == *"$private_name"* ||
        $output != *'line=1 rule="github-pat"'* ]]; then
        printf 'Synthetic Gitleaks match was not rejected with a redacted location (status %s).\n' "$status" >&2
        exit 1
    fi
    if (($# == 0)) && [[ $output != *"$affected"* ]]; then
        printf 'Gitleaks report did not identify the affected commit.\n' >&2
        exit 1
    fi
}
check_finding
mkdir candidate
cp -- "$private_name" candidate/
check_finding candidate

git rm -q -- "$private_name"
git commit -qm removed
check_finding

printf 'not a Gitleaks archive\n' >bad-archive
status=0
output=$(VINTAR_GITLEAKS_ARCHIVE="$scratch/bad-archive" bash "$scanner" 2>&1) || status=$?
[[ $status == 2 && $output == *'SHA-256 mismatch'* ]]
printf 'Gitleaks failure and redaction checks passed.\n'
