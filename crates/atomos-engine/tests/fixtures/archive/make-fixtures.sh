#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# A Debian archive of a test's own, for a whole build that reaches no
# network (tests/offline.rs): one suite, `trixie`, in two components --
# `main`, with the package a step installs, and `rescue`, with the package
# the initramfs takes its rescue shell from -- signed by a key of its own,
# whose public half is `signer.pgp`. Laid out as Debian's archive is, so that
# it is served from a directory as it stands: the release file under
# `dists/`, each index in its xz form under `by-hash/` too, the packages
# under `pool/`.
#
# Run by hand, once, with GnuPG, dpkg-deb, xz and Python; the files it writes
# are committed. Nothing builds or runs this. The key and every signature
# are dated 2026-10-01 00:00:00 UTC, the release file says so too and names
# no Valid-Until: what the tests read never expires, and a build verifies it
# as of its own now, as every build does.
#
# The packages:
#   greeting 2.0-1     a file, and a maintainer script that writes another:
#                      what a step installs, over the 1.0-1 the test's base
#                      image holds
#   busybox-static     a static program of the smallest kind -- it exits --
#                      where the rescue shell is: what the initramfs carries

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
at="20261001T000000"
gpg=(gpg --batch --quiet --pinentry-mode loopback --passphrase '' --faked-system-time "$at!")

rm -rf "$here/dists" "$here/pool" "$here/signer.pgp"

"${gpg[@]}" --quick-generate-key 'atomos test archive <archive@atomos.invalid>' ed25519 cert,sign never
"${gpg[@]}" --export > "$here/signer.pgp"

# A package of `name` at `version`, in `component`, holding what `tree` holds.
package() {
    local name="$1" version="$2" component="$3" tree="$4"
    local file="${name}_${version#*:}_amd64.deb"
    local pool="pool/$component/${name:0:1}/$name"
    mkdir -p "$tree/DEBIAN" "$here/$pool"
    cat > "$tree/DEBIAN/control" <<CONTROL
Package: $name
Version: $version
Architecture: amd64
Maintainer: atomos test archive <archive@atomos.invalid>
Installed-Size: 1
Description: $name, for a build that reaches no network
 Made by make-fixtures.sh beside it.
CONTROL
    SOURCE_DATE_EPOCH=1790812800 dpkg-deb --root-owner-group -Zxz --build "$tree" \
        "$here/$pool/$file" >/dev/null
}

mkdir -p "$work/greeting/usr/share/greeting"
printf 'hello, again\n' > "$work/greeting/usr/share/greeting/hello"
mkdir -p "$work/greeting/DEBIAN"
cat > "$work/greeting/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
mkdir -p /var/lib/greeting
echo configured > /var/lib/greeting/state
POSTINST
chmod 755 "$work/greeting/DEBIAN/postinst"
package greeting 2.0-1 main "$work/greeting"

# The smallest static program for x86-64: one segment, `exit(0)`.
mkdir -p "$work/busybox-static/usr/bin"
python3 -I - "$work/busybox-static/usr/bin/busybox" <<'PY'
import struct, sys
code = bytes.fromhex('b83c00000031ff0f05')  # mov eax, 60; xor edi, edi; syscall
base, start = 0x400000, 64 + 56
header = b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack(
    '<HHIQQQIHHHHHH', 2, 62, 1, base + start, 64, 0, 0, 64, 56, 1, 0, 0, 0)
segment = struct.pack('<IIQQQQQQ', 1, 5, 0, base, base, start + len(code),
                      start + len(code), 0x1000)
open(sys.argv[1], 'wb').write(header + segment + code)
PY
chmod 755 "$work/busybox-static/usr/bin/busybox"
package busybox-static 1:1.37.0-1 rescue "$work/busybox-static"

# Each component's index, unpacked and in its xz form, and the latter by its
# hash too, which is where a build fetches it from.
dists="$here/dists/trixie"
for component in main rescue; do
    directory="$dists/$component/binary-amd64"
    mkdir -p "$directory/by-hash/SHA256"
    : > "$directory/Packages"
    for deb in "$here"/pool/"$component"/*/*/*.deb; do
        relative="${deb#"$here"/}"
        dpkg-deb --field "$deb" Package Version Architecture Maintainer Installed-Size \
            Description >> "$directory/Packages"
        printf 'Filename: %s\nSize: %s\nSHA256: %s\n\n' "$relative" \
            "$(stat -c %s "$deb")" "$(sha256sum "$deb" | cut -d' ' -f1)" >> "$directory/Packages"
    done
    xz --keep --force -9 "$directory/Packages"
    cp "$directory/Packages.xz" \
        "$directory/by-hash/SHA256/$(sha256sum "$directory/Packages.xz" | cut -d' ' -f1)"
done

# The release file, naming every index by its hash and size, signed inline.
{
    printf 'Origin: atomos\nLabel: atomos test archive\nSuite: trixie\nCodename: trixie\n'
    printf 'Date: Thu, 01 Oct 2026 00:00:00 UTC\nAcquire-By-Hash: yes\n'
    printf 'Architectures: amd64\nComponents: main rescue\n'
    printf 'Description: a Debian archive of a test of its own\nSHA256:\n'
    for component in main rescue; do
        for name in Packages Packages.xz; do
            path="$component/binary-amd64/$name"
            printf ' %s %16s %s\n' "$(sha256sum "$dists/$path" | cut -d' ' -f1)" \
                "$(stat -c %s "$dists/$path")" "$path"
        done
    done
} | "${gpg[@]}" --clearsign --digest-algo SHA256 > "$dists/InRelease"
