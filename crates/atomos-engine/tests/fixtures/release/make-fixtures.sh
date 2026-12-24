#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# The fixtures of a release's verification (crates/atomos-engine/tests/
# release.rs): one small release in each form a project authenticates
# it in -- a detached signature over the file, one over the file
# decompressed (kernel.org's), a clear-signed list of checksums, a signed
# git tag -- by a key made here and thrown away, and the same signed by a
# second key, which the breakers present as the wrong one, alone and in one
# key file beside the first (signer-and-other.pgp). Every key and every
# signature is made at one instant, gpg's clock fixed in its configuration
# so that git's signing of the tag reads it too: the moment the tests'
# recipe says the release was signed at (tests/release.rs, SIGNED_AT), the
# same in every run. Run on a build VM (gpg, git, xz and gzip there); its
# output is committed.
#
#   crates/atomos-engine/tests/fixtures/release/make-fixtures.sh <directory>
set -euo pipefail
out=$(realpath "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg" TZ=UTC LC_ALL=C
mkdir -m 700 "$GNUPGHOME"
printf 'faked-system-time 20261223T034351!\n' > "$GNUPGHOME/gpg.conf"
for who in signer other; do
    gpg --batch --quiet --passphrase '' --quick-generate-key "$who <$who@example.invalid>" ed25519 sign never
    gpg --batch --armor --export "$who@example.invalid" > "$out/$who.asc"
done
# Both keys' certificates, one after the other in one binary key file.
{ gpg --batch --dearmor < "$out/signer.asc"; gpg --batch --dearmor < "$out/other.asc"; } > "$out/signer-and-other.pgp"
# The release: one file in a tar, as a project packs one.
mkdir -p "$work/release-1.0"
printf 'a release\n' > "$work/release-1.0/README"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$work" -cf "$work/release-1.0.tar" release-1.0
gzip -n -9 < "$work/release-1.0.tar" > "$out/release-1.0.tar.gz"
xz -9 < "$work/release-1.0.tar" > "$out/release-1.0.tar.xz"
sign() { gpg --batch --quiet --digest-algo SHA512 --local-user "$1@example.invalid" "${@:2}"; }
sign signer --armor --detach-sign -o "$out/release-1.0.tar.gz.asc" "$out/release-1.0.tar.gz"
sign other --armor --detach-sign -o "$out/release-1.0.tar.gz.other.asc" "$out/release-1.0.tar.gz"
sign signer --armor --detach-sign -o "$out/release-1.0.tar.sign" "$work/release-1.0.tar"
(cd "$out" && sha256sum release-1.0.tar.gz release-1.0.tar.xz) > "$work/sha256sums"
sign signer --clearsign -o "$out/sha256sums.asc" "$work/sha256sums"
# A signed tag of a repository holding the release's file.
git init -q "$work/repository"
cp "$work/release-1.0/README" "$work/repository/"
git -C "$work/repository" -c user.name=signer -c user.email=signer@example.invalid add README
GIT_COMMITTER_DATE="1000000000 +0000" GIT_AUTHOR_DATE="1000000000 +0000" git -C "$work/repository" -c user.name=signer -c user.email=signer@example.invalid commit -q -m release
GIT_COMMITTER_DATE="1000000001 +0000" git -C "$work/repository" -c user.name=signer -c user.email=signer@example.invalid -c gpg.program=gpg -c user.signingkey=signer@example.invalid tag -s -m 'Release 1.0' v1.0
git -C "$work/repository" cat-file tag v1.0 > "$out/release-1.0.tag"
git -C "$work/repository" rev-parse v1.0 v1.0^{commit} v1.0^{tree} > "$out/release-1.0.tag.names"
