#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The commits tests/administrator.rs reads, made by Git and ssh-keygen
# themselves: one signed with a key of ssh-keygen's, its public half beside
# it, and one not signed. The private half is thrown away with the
# repository. Run from this directory; it writes signed.commit,
# unsigned.commit and signer.pub over what is here.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

ssh-keygen -q -t ed25519 -N '' -C fixture -f "$work/signer"
git init -q "$work/repository"
cd "$work/repository"
git config user.name "A Administrator"
git config user.email "administrator@example.com"
git config gpg.format ssh
git config user.signingkey "$work/signer"
export GIT_AUTHOR_DATE="2026-12-12T10:00:00+0100" GIT_COMMITTER_DATE="2026-12-12T10:00:00+0100"
git commit -q --allow-empty --no-gpg-sign -m "not signed"
git cat-file commit HEAD > "$here/unsigned.commit"
git commit -q --allow-empty -S -m "signed by an administrator"
git cat-file commit HEAD > "$here/signed.commit"
cut -d' ' -f1,2 "$work/signer.pub" > "$here/signer.pub"
