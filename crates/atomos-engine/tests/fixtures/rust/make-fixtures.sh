#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Writes the fixtures of the reader of Rust's release manifests
# (atomos_engine::rust), a test toolchain project's, reaching no network:
#
#   release-key.asc          a toolchain project's release key, made here,
#   release-key.pin          and its pin, the SHA-256 of its key packet as a
#                            version-4 fingerprint frames it: what the test
#                            pins
#   dist/                    its releases: the manifest of 1.100.1, signed,
#                            naming three components by address and hash;
#                            a manifest of 0.0.0 that is no manifest, signed
#                            too
#
# The components are packed here, as the Rust project packs its own, only for
# the hashes the manifest names; no test reads them, and they are not kept.
#
# Run by hand, once, with GnuPG, GNU tar and xz. The secret key is made in a
# directory of its own and goes with it.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

version=1.100.1
target=x86_64-unknown-linux-gnu
releases=https://rust.test/dist
day=2026-11-27

rm -rf "$here/dist"
mkdir -p "$here/dist"

# The components, each a folder below one named for it, as the Rust
# project's tarballs are, in the order of their names.
manifest="manifest-version = \"2\"\ndate = \"$day\"\n\n[pkg.rust]\nversion = \"$version (0000000 $day)\"\n"
for name in cargo rustc rust-std; do
    outer="$name-$version-$target"
    mkdir -p "$work/$outer/$name"
    printf 'stands in for %s\n' "$name" >"$work/$outer/$name/stand-in"
    file="$outer.tar.xz"
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 \
        -C "$work" -cf - "$outer" | xz -9 -c >"$work/$file"
    hash="$(sha256sum "$work/$file" | cut -d' ' -f1)"
    manifest+="\n[pkg.$name.target.$target]\navailable = true\n"
    manifest+="xz_url = \"$releases/$day/$file\"\nxz_hash = \"$hash\"\n"
done
printf "$manifest" >"$here/dist/channel-rust-$version.toml"
printf 'not a manifest\n' >"$here/dist/channel-rust-0.0.0.toml"

# The key, and the signatures.
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg=(gpg --batch --quiet --pinentry-mode loopback --passphrase '' --faked-system-time "20261127T120000!")
"${gpg[@]}" --quick-generate-key 'atomos test toolchain' ed25519 sign never
"${gpg[@]}" --armor --export >"$here/release-key.asc"
# The pin: an ed25519 key's packet is short, so gpg writes it in the old
# format with a length of one byte, 0x98 and the length; the fingerprint's
# frame is 0x99 and the length in two.
"${gpg[@]}" --export >"$work/key"
test "$(od -An -tx1 -N1 "$work/key" | tr -d ' ')" = 98
length="$(od -An -tu1 -j1 -N1 "$work/key" | tr -d ' ')"
{
    printf '\x99\x00'
    printf "\\x$(printf %02x "$length")"
    tail -c +3 "$work/key" | head -c "$length"
} | sha256sum | cut -d' ' -f1 >"$here/release-key.pin"
for signed in "$version" 0.0.0; do
    "${gpg[@]}" --armor --digest-algo SHA256 --detach-sign \
        --output "$here/dist/channel-rust-$signed.toml.asc" "$here/dist/channel-rust-$signed.toml"
done
