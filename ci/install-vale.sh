#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Vale, the prose linter the manual's style is checked with (decision 0073),
# installed into a prefix: /usr/local by ci/host-setup.sh, ~/.local for a
# person without root.
#
#     bash ci/install-vale.sh /usr/local
#
# Debian 13 packages no Vale, and its Go (1.24) builds none newer than 3.12,
# a year and a half old: 3.13 asks for Go 1.25.3, 3.31 for 1.27.3. So the
# project's release is taken, pinned here by its version and SHA-256 -- the
# hash read from what was downloaded, from the release's checksums file and
# from GitHub's digest of the asset, all three the same -- and refused where
# a byte differs. The version is raised here, deliberately, with the hash.
set -euo pipefail

VERSION=3.31.0
SHA256=78a1eb4c3ba135e90867cad31d4c3833aa14fb996a1ac1c8c15b1bdadf95c407
URL="https://github.com/vale-cli/vale/releases/download/v${VERSION}/vale_${VERSION}_Linux_64-bit.tar.gz"

prefix="${1:?the prefix to install into: /usr/local, or ~/.local}"
if [ -x "$prefix/bin/vale" ] && [ "$("$prefix/bin/vale" --version)" = "vale version ${VERSION}" ]; then
    echo "install-vale: vale ${VERSION} is in $prefix/bin already"
    exit 0
fi

scratch="$(mktemp -d)"
trap 'rm -r "$scratch"' EXIT
curl --fail --silent --show-error --location --proto '=https' --tlsv1.3 \
    --output "$scratch/vale.tar.gz" "$URL"
if ! echo "${SHA256}  $scratch/vale.tar.gz" | sha256sum --check --status; then
    echo "install-vale: the archive at $URL is not the one pinned here (SHA-256 ${SHA256}); nothing installed" >&2
    exit 1
fi
mkdir "$scratch/unpacked"
tar --extract --gzip --file "$scratch/vale.tar.gz" --directory "$scratch/unpacked" vale
install -D --mode 0755 "$scratch/unpacked/vale" "$prefix/bin/vale"
echo "install-vale: vale ${VERSION} installed in $prefix/bin"
