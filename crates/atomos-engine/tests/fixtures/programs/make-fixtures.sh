#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Writes the fixtures of tests/programs.rs, the image programs built in an
# environment of the test archive's (atomos_engine::programs), reaching no
# network:
#
#   release-key.asc          a toolchain project's release key, made here,
#   release-key.pin          and its pin, the SHA-256 of its key packet as a
#                            version-4 fingerprint frames it: what the test
#                            pins
#   dist/                    its releases: the manifest of 1.100.1, signed,
#                            and its three components; a manifest of 0.0.0
#                            that is no manifest, signed too; a manifest of
#                            1.100.2 that names 1.100.1, signed
#   crates/tiny/             one crate, as crates.io serves a .crate
#   workspace.tar            the test's workspace: one crate, which depends
#                            on the crate above, a lock file pinning its
#                            checksum, a .cargo/config.toml of the
#                            processor's flags, and documentation and a
#                            hidden file a build does not read -- a tar, so
#                            that its manifest and source are not taken for
#                            atomos's own
#
# The components stand in for Rust's: `cargo` is a shell script that checks
# that what a build lays is where cargo looks, and that cargo's home holds
# the one configuration there is; then makes every program it is asked for
# of a static one the environment holds (busybox, or /etc/stand-in/program
# where the test lays one), with what it was given -- its arguments,
# SOURCE_DATE_EPOCH, the revision stated (ATOMOS_COMMIT, ATOMOS_COMMIT_DATE),
# its home's configuration -- written after it, for the test to read;
# `rustc` exits.
#
# Run by hand, once, with GnuPG, GNU tar, xz and gzip. The secret key is made
# in a directory of its own and goes with it.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

version=1.100.1
target=x86_64-unknown-linux-gnu
releases=https://rust.test/dist
day=2026-11-27

rm -rf "$here/dist" "$here/crates" "$here/workspace.tar"
mkdir -p "$here/dist/$day" "$here/crates/tiny"

# A tarball as the Rust project's and crates.io's are: every member below one
# folder, owned by nobody in particular, in the order of its names.
packed() {
    local from="$1" folder="$2" out="$3"
    shift 3
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 \
        -C "$from" -cf - "$folder" | "$@" >"$out"
}

# The components.
component() {
    local name="$1" folder="$2"
    mkdir -p "$work/$name-$version-$target/$folder"
    printf '%s\n' "$folder" >"$work/$name-$version-$target/components"
    printf '#!/bin/sh\n' >"$work/$name-$version-$target/install.sh"
}

component cargo cargo
mkdir -p "$work/cargo-$version-$target/cargo/bin"
cat >"$work/cargo-$version-$target/cargo/bin/cargo" <<'CARGO'
#!/bin/sh
# Stands in for cargo in atomos_engine's tests of the programs' build: what a
# build laid has to be where cargo looks, at the paths a release is built at
# (data/release-paths); the workspace's .cargo/config.toml is not there, nor
# any but cargo's home's, nor what of the workspace a build does not read;
# and every program asked for is made of a static one the environment holds,
# with what this was given written after it.
set -e
crates=/cargo/registry/src/index.crates.io-1949cf8c6b5b557f
test -f /atomos/Cargo.lock
test -f /atomos/crates/a/src/main.rs
test ! -e /atomos/.cargo
test ! -e /atomos/docs
test ! -e /atomos/crates/a/.hidden
test ! -e /atomos/rust-toolchain.toml
test ! -e /.cargo
test -f "$crates/tiny-1.0.0/src/lib.rs"
test -f "$crates/tiny-1.0.0/.cargo-checksum.json"
test "$CARGO_HOME" = /cargo
test "$CARGO_TARGET_DIR" = /atomos/target
test "$PWD" = /
test -x "${0%/*}/rustc"
program=/usr/bin/busybox
if [ -f /etc/stand-in/program ]; then
    program=/etc/stand-in/program
fi
mkdir -p "$CARGO_TARGET_DIR/release/deps"
given="$CARGO_TARGET_DIR/given"
{
    printf '\n-- given to cargo --\n'
    printf 'arguments: %s\n' "$*"
    printf 'SOURCE_DATE_EPOCH: %s\n' "${SOURCE_DATE_EPOCH-unset}"
    printf 'ATOMOS_COMMIT: %s\n' "${ATOMOS_COMMIT-unset}"
    printf 'ATOMOS_COMMIT_DATE: %s\n' "${ATOMOS_COMMIT_DATE-unset}"
    cat "$CARGO_HOME/config.toml"
} >"$given"
echo objects >"$CARGO_TARGET_DIR/release/deps/a.o"
while [ $# -gt 0 ]; do
    if [ "$1" = --package ]; then
        cat "$program" "$given" >"$CARGO_TARGET_DIR/release/$2"
        shift
    fi
    shift
done
CARGO
chmod 755 "$work/cargo-$version-$target/cargo/bin/cargo"

component rustc rustc
mkdir -p "$work/rustc-$version-$target/rustc/bin" "$work/rustc-$version-$target/rustc/lib" \
    "$work/rustc-$version-$target/rustc/share/man/man1"
printf '#!/bin/sh\nexit 0\n' >"$work/rustc-$version-$target/rustc/bin/rustc"
chmod 755 "$work/rustc-$version-$target/rustc/bin/rustc"
printf 'stands in for the compiler\n' >"$work/rustc-$version-$target/rustc/lib/librustc_driver.so"
printf 'left out\n' >"$work/rustc-$version-$target/rustc/share/man/man1/rustc.1"

component rust-std "rust-std-$target"
mkdir -p "$work/rust-std-$version-$target/rust-std-$target/lib/rustlib/$target/lib"
printf 'stands in for the standard library\n' \
    >"$work/rust-std-$version-$target/rust-std-$target/lib/rustlib/$target/lib/libstd.rlib"

manifest="manifest-version = \"2\"\ndate = \"$day\"\n\n[pkg.rust]\nversion = \"$version (0000000 $day)\"\n"
for name in cargo rustc rust-std; do
    file="$name-$version-$target.tar.xz"
    packed "$work" "$name-$version-$target" "$here/dist/$day/$file" xz -9 -c
    hash="$(sha256sum "$here/dist/$day/$file" | cut -d' ' -f1)"
    manifest+="\n[pkg.$name.target.$target]\navailable = true\n"
    manifest+="xz_url = \"$releases/$day/$file\"\nxz_hash = \"$hash\"\n"
done
printf "$manifest" >"$here/dist/channel-rust-$version.toml"
printf 'not a manifest\n' >"$here/dist/channel-rust-0.0.0.toml"
cp "$here/dist/channel-rust-$version.toml" "$here/dist/channel-rust-1.100.2.toml"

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
for signed in "$version" 0.0.0 1.100.2; do
    "${gpg[@]}" --armor --digest-algo SHA256 --detach-sign \
        --output "$here/dist/channel-rust-$signed.toml.asc" "$here/dist/channel-rust-$signed.toml"
done

# The crate.
mkdir -p "$work/tiny-1.0.0/src"
printf '[package]\nname = "tiny"\nversion = "1.0.0"\nedition = "2024"\n' \
    >"$work/tiny-1.0.0/Cargo.toml"
printf 'pub fn tiny() {}\n' >"$work/tiny-1.0.0/src/lib.rs"
packed "$work" tiny-1.0.0 "$here/crates/tiny/tiny-1.0.0.crate" gzip -9 -n -c

# The workspace.
checksum="$(sha256sum "$here/crates/tiny/tiny-1.0.0.crate" | cut -d' ' -f1)"
repo="$work/workspace"
mkdir -p "$repo/.cargo" "$repo/crates/a/src" "$repo/docs"
printf 'not read by a build\n' >"$repo/docs/README.md"
printf 'not read by a build\n' >"$repo/crates/a/.hidden"
printf '[workspace]\nmembers = ["crates/a"]\nresolver = "3"\n' >"$repo/Cargo.toml"
printf '[toolchain]\nchannel = "%s"\n' "$version" >"$repo/rust-toolchain.toml"
printf '[target.x86_64-unknown-linux-gnu]\nrustflags = ["-C", "target-cpu=x86-64-v3"]\n\n[env]\nCFLAGS_x86_64_unknown_linux_gnu = "-march=x86-64-v3"\n' \
    >"$repo/.cargo/config.toml"
printf '[package]\nname = "a"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\ntiny = "1.0.0"\n' \
    >"$repo/crates/a/Cargo.toml"
printf 'fn main() {\n    tiny::tiny();\n}\n' >"$repo/crates/a/src/main.rs"
printf '# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = "a"\nversion = "0.1.0"\ndependencies = [\n "tiny",\n]\n\n[[package]]\nname = "tiny"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "%s"\n' \
    "$checksum" >"$repo/Cargo.lock"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -C "$repo" \
    -cf "$here/workspace.tar" .cargo Cargo.lock Cargo.toml crates docs rust-toolchain.toml
