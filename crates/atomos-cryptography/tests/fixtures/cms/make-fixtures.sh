#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# ML-DSA in CMS as RFC 9882 puts it, written by another implementation:
# OpenSSL 3.5's `cms` command, which signs ML-DSA with signed attributes
# (it refuses to sign ML-DSA without them). For each parameter set, a key
# and a self-signed certificate made by `openssl req`, and a detached
# SignedData over the ten bytes "a document" (no newline) carrying the
# certificate, its digest the weakest the set may name: SHA-256 for
# ML-DSA-44, SHA-384 for ML-DSA-65, SHA-512 for ML-DSA-87. In PEM, so
# that the files are text. Run by hand on a machine with OpenSSL 3.5; the files it
# writes are committed and read by tests/cms.rs. Nothing builds or runs
# this.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
printf 'a document' > "$work/document"
for set in 44:sha256 65:sha384 87:sha512; do
    bits="${set%%:*}"
    digest="${set#*:}"
    openssl genpkey -algorithm "ML-DSA-$bits" -out "$work/key.pem"
    openssl req -new -x509 -key "$work/key.pem" -subj "/CN=ML-DSA-$bits signer" \
        -set_serial "$bits" -days 36500 -out "$work/signer.crt"
    openssl cms -sign -binary -md "$digest" -in "$work/document" \
        -signer "$work/signer.crt" -inkey "$work/key.pem" \
        -outform PEM -out "$here/ml-dsa-$bits.p7s"
done
