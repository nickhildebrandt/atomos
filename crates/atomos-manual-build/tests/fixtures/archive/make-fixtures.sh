#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# A Debian archive of the oracle tasks' tests' own (src/oracles.rs,
# src/main.rs, tests/tasks.rs): one suite, `trixie`, one component, `main`,
# signed by a key of its own whose public half is `signer.pgp` -- the
# smallest archive a list of packages is pinned from and laid out of. Laid
# out as Debian's archive is, so that it is served from a directory as it
# stands: the release file under `dists/`, the index in its xz form under
# `by-hash/` too, the packages under `pool/`.
#
# Run by hand, once, with GnuPG, dpkg-deb and xz; the files it writes are
# committed. Nothing builds or runs this. The key and the signature are
# dated 2026-10-01 00:00:00 UTC, the release file says so too and names no
# Valid-Until: what the tests read never expires.
#
# The packages:
#   base        Essential: a program and a link to it, the root of the root
#   helpers     required, needing base: a program of its own
#   greeting    optional, needing helpers: a file -- what a list names

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
at="20261001T000000"
gpg=(gpg --batch --quiet --pinentry-mode loopback --passphrase '' --faked-system-time "$at!")

rm -rf "$here/dists" "$here/pool" "$here/signer.pgp"

"${gpg[@]}" --quick-generate-key 'atomos oracle test archive <archive@atomos.invalid>' ed25519 cert,sign never
"${gpg[@]}" --export > "$here/signer.pgp"

# A package of `name` at `version`, holding what `tree` holds, with the
# control fields `fields` adds -- Essential, Priority, Depends.
package() {
    local name="$1" version="$2" tree="$3" fields="${4:-}"
    local file="${name}_${version#*:}_amd64.deb"
    local pool="pool/main/${name:0:1}/$name"
    mkdir -p "$tree/DEBIAN" "$here/$pool"
    {
        printf 'Package: %s\nVersion: %s\nArchitecture: amd64\n' "$name" "$version"
        [ -n "$fields" ] && printf '%s\n' "$fields"
        printf 'Maintainer: atomos test archive <archive@atomos.invalid>\nInstalled-Size: 1\n'
        printf 'Description: %s, for the oracle tasks'"'"' tests\n' "$name"
        printf ' Made by make-fixtures.sh beside it.\n'
    } > "$tree/DEBIAN/control"
    SOURCE_DATE_EPOCH=1790812800 dpkg-deb --root-owner-group -Zxz --build "$tree" \
        "$here/$pool/$file" >/dev/null
}

tree="$work/base"
mkdir -p "$tree/usr/bin"
printf '#!/bin/sh\necho base\n' > "$tree/usr/bin/base"
chmod 755 "$tree/usr/bin/base"
ln -s base "$tree/usr/bin/again"
package base 1.0 "$tree" $'Essential: yes\nPriority: required'

tree="$work/helpers"
mkdir -p "$tree/usr/sbin"
printf '#!/bin/sh\necho helper\n' > "$tree/usr/sbin/helper"
chmod 755 "$tree/usr/sbin/helper"
package helpers 1.0 "$tree" $'Priority: required\nDepends: base'

tree="$work/greeting"
mkdir -p "$tree/usr/share/greeting"
printf 'hello, again\n' > "$tree/usr/share/greeting/hello"
package greeting 2.0-1 "$tree" $'Priority: optional\nDepends: helpers'

# The index, unpacked and in its xz form, and the latter by its hash too,
# which is where a pin fetches it from.
dists="$here/dists/trixie"
directory="$dists/main/binary-amd64"
mkdir -p "$directory/by-hash/SHA256"
: > "$directory/Packages"
for deb in "$here"/pool/main/*/*/*.deb; do
    relative="${deb#"$here"/}"
    dpkg-deb --field "$deb" Package Version Architecture Essential Priority \
        Depends Maintainer Installed-Size Description >> "$directory/Packages"
    printf 'Filename: %s\nSize: %s\nSHA256: %s\n\n' "$relative" \
        "$(stat -c %s "$deb")" "$(sha256sum "$deb" | cut -d' ' -f1)" >> "$directory/Packages"
done
xz --keep --force -9 "$directory/Packages"
cp "$directory/Packages.xz" \
    "$directory/by-hash/SHA256/$(sha256sum "$directory/Packages.xz" | cut -d' ' -f1)"

# The release file, naming the index by its hash and size, signed inline.
{
    printf 'Origin: atomos\nLabel: atomos oracle test archive\nSuite: trixie\nCodename: trixie\n'
    printf 'Date: Thu, 01 Oct 2026 00:00:00 UTC\nAcquire-By-Hash: yes\n'
    printf 'Architectures: amd64\nComponents: main\n'
    printf 'Description: a Debian archive of a test of its own\nSHA256:\n'
    for name in Packages Packages.xz; do
        path="main/binary-amd64/$name"
        printf ' %s %16s %s\n' "$(sha256sum "$dists/$path" | cut -d' ' -f1)" \
            "$(stat -c %s "$dists/$path")" "$path"
    done
} | "${gpg[@]}" --clearsign --digest-algo SHA256 > "$dists/InRelease"
