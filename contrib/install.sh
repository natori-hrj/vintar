#!/bin/sh
set -eu

OWNER=natori-hrj
REPO=vintar
PROJECT=vintar
BINDIR=${BINDIR:-./bin}

log() { printf '%s: %s\n' "$PROJECT" "$*" >&2; }
die() { log "$*"; exit 1; }

usage() {
  cat <<EOF
Usage: $0 [-b bindir] [tag]

Download and verify a Vintar release binary. The install directory defaults
to ./bin. The tag defaults to the latest GitHub release.

Examples:
  $0 -b /usr/local/bin v0.9.0
  $0 -b ./bin latest
EOF
  exit 2
}

while getopts "b:h" arg; do
  case "$arg" in
    b) BINDIR=$OPTARG ;;
    h) usage ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))
[ "$#" -le 1 ] || usage
TAG=${1:-latest}

download() {
  destination=$1
  url=$2
  case "$url" in
    https://*)
      if command -v curl >/dev/null 2>&1; then
        curl --fail --silent --show-error --location \
          --proto '=https' --proto-redir '=https' --output "$destination" "$url"
      elif command -v wget >/dev/null 2>&1; then
        wget --https-only --quiet --output-document="$destination" "$url"
      else
        die 'curl or wget is required'
      fi
      ;;
    *)
      [ "${VINTAR_ALLOW_INSECURE_TEST_URL:-}" = 1 ] || die 'refusing a non-HTTPS download URL'
      if command -v curl >/dev/null 2>&1; then
        curl --fail --silent --show-error --location --output "$destination" "$url"
      elif command -v wget >/dev/null 2>&1; then
        wget --quiet --output-document="$destination" "$url"
      else
        die 'curl or wget is required'
      fi
      ;;
  esac
}

if [ "$TAG" = latest ]; then
  if [ -n "${VINTAR_LATEST_TAG:-}" ]; then
    TAG=$VINTAR_LATEST_TAG
  else
    api_tmp=$(mktemp "${TMPDIR:-/tmp}/vintar-latest.XXXXXXXX")
    trap 'rm -f -- "$api_tmp"' EXIT HUP INT TERM
    download "$api_tmp" "https://api.github.com/repos/$OWNER/$REPO/releases/latest"
    TAG=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\(v[0-9][0-9.]*\)".*/\1/p' "$api_tmp" | head -n 1)
    rm -f -- "$api_tmp"
    trap - EXIT HUP INT TERM
  fi
fi
printf '%s\n' "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || die "invalid release tag: $TAG"
VERSION=${TAG#v}

raw_os=${VINTAR_TEST_OS:-$(uname -s)}
case "$raw_os" in
  Linux) os=Linux; format=tar.gz; executable=vintar ;;
  Darwin) os=macOS; format=tar.gz; executable=vintar ;;
  MINGW*|MSYS*|CYGWIN*|Windows_NT) os=Windows; format=zip; executable=vintar.exe ;;
  *) die "unsupported operating system: $raw_os" ;;
esac

raw_arch=${VINTAR_TEST_ARCH:-$(uname -m)}
case "$raw_arch" in
  x86_64|amd64) arch=64bit ;;
  arm64|aarch64) arch=ARM64 ;;
  *) die "unsupported architecture: $raw_arch" ;;
esac
[ "$os/$arch" != Windows/ARM64 ] || die 'Windows ARM64 is not published'

archive="${PROJECT}_${VERSION}_${os}-${arch}.${format}"
checksums="${PROJECT}_${VERSION}_checksums.txt"
base=${VINTAR_RELEASE_BASE_URL:-"https://github.com/$OWNER/$REPO/releases/download"}

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/vintar-install.XXXXXXXX")
trap 'rm -rf -- "$tmpdir"' EXIT HUP INT TERM
download "$tmpdir/$archive" "$base/$TAG/$archive"
download "$tmpdir/$checksums" "$base/$TAG/$checksums"

expected=$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1 }' "$tmpdir/$checksums")
[ -n "$expected" ] || die "checksum entry not found for $archive"
printf '%s\n' "$expected" | grep -Eq '^[0-9a-fA-F]{64}$' || die 'invalid checksum entry'
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$tmpdir/$archive" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 256 "$tmpdir/$archive" | awk '{print $1}')
elif command -v openssl >/dev/null 2>&1; then
  actual=$(openssl dgst -sha256 "$tmpdir/$archive" | awk '{print $NF}')
else
  die 'sha256sum, shasum, or openssl is required'
fi
[ "$actual" = "$expected" ] || die "checksum verification failed for $archive"

mkdir "$tmpdir/extract"
case "$format" in
  tar.gz)
    tar -tzf "$tmpdir/$archive" | while IFS= read -r member; do
      case "$member" in vintar|README.md|LICENSE|licenses/hostname_tables.LICENSE) ;; *) exit 1 ;; esac
    done || die 'archive contains an unexpected path'
    tar -tvzf "$tmpdir/$archive" | awk '$1 !~ /^-/ { exit 1 }' || die 'archive contains a non-regular entry'
    tar --no-same-owner --no-same-permissions -xzf "$tmpdir/$archive" -C "$tmpdir/extract"
    ;;
  zip)
    command -v unzip >/dev/null 2>&1 || die 'unzip is required for Windows archives'
    unzip -Z1 "$tmpdir/$archive" | while IFS= read -r member; do
      case "$member" in vintar.exe|README.md|LICENSE|licenses/hostname_tables.LICENSE) ;; *) exit 1 ;; esac
    done || die 'archive contains an unexpected path'
    unzip -q "$tmpdir/$archive" -d "$tmpdir/extract"
    ;;
esac
[ -f "$tmpdir/extract/$executable" ] || die "archive does not contain $executable"
install -d "$BINDIR"
install -m 0755 "$tmpdir/extract/$executable" "$BINDIR/$executable"
log "installed $BINDIR/$executable from $TAG"
