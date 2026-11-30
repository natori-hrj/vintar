# Vintar distribution

Vintar follows the same primary distribution pattern as Trivy: tagged GitHub
Releases provide platform archives, checksums, an SBOM, Sigstore bundles, and
build provenance. The existing `v0.7.2` release predates this workflow and
remains source/module-only. The first later tag containing this workflow is the
first binary release.

## Install a tagged binary

The installer detects Linux or macOS and amd64 or arm64, downloads the exact
archive and checksum manifest from GitHub Releases, verifies SHA-256 before
extracting, rejects unexpected archive paths, and installs only the `vintar`
binary. Windows users should download and verify the zip manually.

Use an explicit tag for CI and other reproducible installations:

```sh
curl -sfL https://raw.githubusercontent.com/natori-hrj/vintar/main/contrib/install.sh \
  | sh -s -- -b ./bin TAG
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

The release also contains `vintar_VERSION_checksums.txt`, `bom.json`, and a
`.sigstore.json` bundle for each signed GoReleaser artifact. The archives
contain the binary, `README.md`, and `LICENSE`. Product binaries use
`CGO_ENABLED=0`, `-trimpath`, and embedded clean VCS metadata.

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

With Cosign installed, verify an artifact bundle against the release workflow:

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
asset is published. GoReleaser cross-builds the five targets, Cosign creates
keyless bundles, and GitHub attests every subject in the checksum manifest.

Linux amd64 is the native-tested release target. Linux arm64, macOS amd64 and
arm64, and Windows amd64 are cross-built and reproducibility-checked but do not
yet have hosted native acceptance. The release notes and this guide must not
describe cross-build success as native validation.

PyPI `vintar==0.6.0` remains the historical Python release. Go releases are
distributed through Go modules and GitHub Release assets rather than PyPI.

Homebrew, apt/rpm, Windows package managers, and container images are adapters
over these release assets and are separate follow-up work. They must consume
the signed checksums instead of rebuilding an unrelated binary.
