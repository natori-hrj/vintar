# Vintar distribution

Vintar follows the same primary distribution pattern as Trivy: tagged GitHub
Releases provide platform archives, checksums, an SBOM, Sigstore bundles, and
build provenance. Version `v0.7.3` is the first binary release; older Go
releases remain source/module-only.

## Install a tagged binary

The installer detects Linux or macOS and amd64 or arm64, downloads the exact
archive and checksum manifest from GitHub Releases, verifies SHA-256 before
extracting, rejects unexpected archive paths, and installs only the `vintar`
binary. Windows users should download and verify the zip manually.

Use the same explicit tag for both the installer URL and the release argument in
CI and other reproducible installations:

```sh
curl -sfL https://raw.githubusercontent.com/natori-hrj/vintar/v0.9.2/contrib/install.sh \
  | sh -s -- -b ./bin v0.9.2
./bin/vintar version
```

Omit `TAG` or pass `latest` only for an interactive installation where an
automatic upgrade is intended. The default destination is `./bin`; choose a
directory already on `PATH` if appropriate. Review the installer before piping
it to a shell in a sensitive environment.

## Published assets

Each binary release publishes the following five archives:

| Target | Archive |
| --- | --- |
| Linux amd64 | `vintar_VERSION_Linux-64bit.tar.gz` |
| Linux arm64 | `vintar_VERSION_Linux-ARM64.tar.gz` |
| macOS amd64 | `vintar_VERSION_macOS-64bit.tar.gz` |
| macOS arm64 | `vintar_VERSION_macOS-ARM64.tar.gz` |
| Windows amd64 | `vintar_VERSION_Windows-64bit.zip` |

Starting with v0.7.4, the release also contains amd64 and arm64 `.deb` and
`.rpm` packages. Every binary release
contains `vintar_VERSION_checksums.txt`, `bom.json`, and a `.sigstore.json`
bundle for each signed GoReleaser artifact. The archives contain the binary,
`README.md`, and `LICENSE` (and, starting with v0.9.0,
`licenses/hostname_tables.LICENSE`). Product binaries use `CGO_ENABLED=0`,
`-trimpath`, and embedded clean VCS metadata.

## Package-manager installation

The official Homebrew tap follows the signed macOS and Linux archives:

```sh
brew install natori-hrj/tap/vintar
```

For Debian or Ubuntu, download the package for the machine architecture and
the checksum manifest from the same release, verify it, and install it with
APT. Replace `VERSION` and `64bit` with the release and architecture (`64bit`
or `ARM64`):

```sh
curl -LO https://github.com/natori-hrj/vintar/releases/download/vVERSION/vintar_VERSION_Linux-64bit.deb
curl -LO https://github.com/natori-hrj/vintar/releases/download/vVERSION/vintar_VERSION_checksums.txt
sha256sum -c vintar_VERSION_checksums.txt --ignore-missing
sudo apt install ./vintar_VERSION_Linux-64bit.deb
```

RPM packages use the same names and verification step:

```sh
curl -LO https://github.com/natori-hrj/vintar/releases/download/vVERSION/vintar_VERSION_Linux-64bit.rpm
curl -LO https://github.com/natori-hrj/vintar/releases/download/vVERSION/vintar_VERSION_checksums.txt
sha256sum -c vintar_VERSION_checksums.txt --ignore-missing
sudo rpm -i vintar_VERSION_Linux-64bit.rpm
```

These are direct, version-pinned package installations. A signed rolling
APT/Yum repository requires a separately managed long-lived OpenPGP key and is
not currently offered; do not configure these downloads as a `trusted=yes`
repository.

## Container image

Version v0.7.4 and later tags publish one non-root, multi-platform image for
linux/amd64 and linux/arm64. Pin a version in automation:

```sh
docker run --rm ghcr.io/natori-hrj/vintar:vVERSION version
```

The image runs as UID/GID 65532 and uses `/workspace` as its working directory.
Mount only the files needed by the command, and make output locations writable
by that identity. Do not mount a container-engine socket.

Cosign verifies the keyless signature made by the release workflow:

```sh
cosign verify \
  --certificate-identity-regexp \
    '^https://github.com/natori-hrj/vintar/.github/workflows/vintar-release.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/natori-hrj/vintar:vVERSION
```

After authenticating to GHCR, GitHub CLI verifies the separately attached
build provenance:

```sh
gh attestation verify oci://ghcr.io/natori-hrj/vintar:vVERSION \
  --repo natori-hrj/vintar
```

## Verify a manual download

Download an archive and its checksum manifest from the same GitHub Release,
then verify before extracting:

```sh
sha256sum -c vintar_VERSION_checksums.txt --ignore-missing
```

On macOS, use `shasum -a 256 -c` with a manifest containing only the selected
archive line. On Windows, compare `Get-FileHash -Algorithm SHA256` with that
line. The checksum detects corruption relative to the manifest; verify the
Sigstore bundle or GitHub attestation when the release trust path matters.

With Cosign v3 or newer installed (verified with v3.1.6), verify an artifact
bundle against the release workflow. On Cosign v2.4.1 or newer (verified with
v2.4.1), also pass `--new-bundle-format` because `.sigstore.json` uses Sigstore
Bundle v0.3:

```sh
cosign verify-blob \
  --bundle ARCHIVE.sigstore.json \
  --certificate-identity-regexp \
    '^https://github.com/natori-hrj/vintar/.github/workflows/vintar-release.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ARCHIVE
```

GitHub CLI can verify the build provenance attached to a downloaded archive:

```sh
gh attestation verify ARCHIVE --repo natori-hrj/vintar
```

## Build and publication boundary

Pushing an annotated final semantic-version tag triggers the release workflow.
It first confirms that the tag, `CHANGELOG.md`, CLI version, commit metadata,
and CGO setting agree. It then runs the complete pinned Go CI gate before any
asset is published. GoReleaser cross-builds the five archive targets and Linux
packages, Cosign creates keyless bundles, and GitHub attests every subject in
the checksum manifest. Version v0.7.4 and later tags also publish the non-root
multi-platform GHCR image with an OCI SBOM, keyless Cosign
signature, and GitHub provenance.

Linux amd64 is the native-tested release target. Linux arm64, macOS amd64 and
arm64, and Windows amd64 are cross-built and reproducibility-checked but do not
yet have hosted native acceptance. The release notes and this guide must not
describe cross-build success as native validation.

PyPI `vintar==0.6.0` remains the historical Python release. Go releases are
distributed through Go modules and GitHub Release assets rather than PyPI.

Homebrew, deb/rpm, and container images are adapters over the same release
binaries. Windows package-manager support and signed rolling APT/Yum
repositories remain follow-up work.
