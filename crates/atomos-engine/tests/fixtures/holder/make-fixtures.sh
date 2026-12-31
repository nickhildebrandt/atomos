#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# The fixtures of a release held to its second holder (crates/atomos-engine/
# tests/holder.rs): a release whose project keeps no repository, and a
# holder's copy of it as a distribution keeps one -- a file it removed, one
# it changed, one it made no longer executable, one it added -- described by
# a clear-signed `.dsc` as dpkg-source writes one, signed by a key made here
# and thrown away; the same description signed by a second key, which the
# breakers present as the wrong one; and one that names another archive.
# Every key and signature is made at one instant, gpg's clock fixed in its
# configuration: the same in every run. Run on a build VM (gpg, xz and
# gzip there); its output is committed.
#
#   crates/atomos-engine/tests/fixtures/holder/make-fixtures.sh <directory>
set -euo pipefail
out=$(realpath "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg" TZ=UTC LC_ALL=C
mkdir -m 700 "$GNUPGHOME"
printf 'faked-system-time 20261231T020000!\n' > "$GNUPGHOME/gpg.conf"
for who in holder other; do
    gpg --batch --quiet --passphrase '' --quick-generate-key "$who <$who@example.invalid>" ed25519 sign never
    gpg --batch --armor --export "$who@example.invalid" > "$out/$who.asc"
done
pack() { tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$work/$1" -cf - "$2"; }
# The release as its project packs it.
mkdir -p "$work/r/x-1.0/src"
printf 'a release\n' > "$work/r/x-1.0/README"
printf 'int a;\n' > "$work/r/x-1.0/src/a.c"
printf 'not free\n' > "$work/r/x-1.0/nonfree.bin"
printf '#!/bin/sh\n' > "$work/r/x-1.0/run.sh"
chmod 0644 "$work/r/x-1.0/README" "$work/r/x-1.0/src/a.c" "$work/r/x-1.0/nonfree.bin"
chmod 0755 "$work/r/x-1.0/run.sh"
pack r x-1.0 | gzip -n -9 > "$out/x-1.0.tar.gz"
# The holder's copy: the free part, one file patched, one no longer run, one
# of its own.
mkdir -p "$work/h/x-1.0+dfsg/src"
printf 'a release\n' > "$work/h/x-1.0+dfsg/README"
printf 'int a; /* patched */\n' > "$work/h/x-1.0+dfsg/src/a.c"
printf '#!/bin/sh\n' > "$work/h/x-1.0+dfsg/run.sh"
printf 'repacked\n' > "$work/h/x-1.0+dfsg/README.source"
chmod 0644 "$work/h/x-1.0+dfsg/README" "$work/h/x-1.0+dfsg/src/a.c" "$work/h/x-1.0+dfsg/run.sh" "$work/h/x-1.0+dfsg/README.source"
pack h x-1.0+dfsg | xz -9 > "$out/x_1.0+dfsg.orig.tar.xz"
describe() {
    printf 'Format: 3.0 (quilt)\nSource: x\nVersion: %s\nChecksums-Sha256:\n %s %s %s\n %s 30 x_%s.debian.tar.xz\nFiles:\n %s %s %s\n' \
        "$1" "$2" "$3" x_1.0+dfsg.orig.tar.xz \
        e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 "$1" \
        0123456789abcdef0123456789abcdef "$3" x_1.0+dfsg.orig.tar.xz
}
sha=$(sha256sum < "$out/x_1.0+dfsg.orig.tar.xz" | cut -d' ' -f1)
size=$(stat -c %s "$out/x_1.0+dfsg.orig.tar.xz")
sign() { gpg --batch --quiet --digest-algo SHA512 --local-user "$1@example.invalid" --clearsign; }
describe 1.0+dfsg-1 "$sha" "$size" | sign holder > "$out/x_1.0+dfsg-1.dsc"
describe 1.0+dfsg-1 "$sha" "$size" | sign other > "$out/x_1.0+dfsg-1.other.dsc"
describe 1.0+dfsg-2 "$(printf '%064d' 0)" "$size" | sign holder > "$out/x_1.0+dfsg-2.dsc"
