#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# A content signer of the tests' own, as Mozilla's autograph signs Remote
# Settings' collections: a root (`root.pem`, ECDSA P-384, an authority),
# an intermediate below it, and the signer below that (`chain.pem`, the
# signer first, as a signature's `x5u` serves it): an ECDSA P-384 key
# (`signer.key`, PKCS #8), `id-kp-codeSigning` in its and the
# intermediate's extended key usage, and the name
# `onecrl.content-signature.mozilla.org` -- the signer of OneCRL's and
# CRLite's collections -- in its subjectAltName. Each certificate is valid
# from 2026-01-01 to 2036-01-01. tests/revocation.rs signs the changesets
# it publishes with the key, and holds them to the root in place of
# Mozilla's. Run by hand with OpenSSL 3; the files it writes beside itself
# are committed. Nothing builds or runs this. The key is no secret: it signs
# nothing but the tests' changesets, under a root nothing but those tests
# trusts.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -r -- "$work"' EXIT

from=20260101000000Z
until=20360101000000Z

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$work/root.key"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$work/intermediate.key"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$here/signer.key"

cat > "$work/extensions.cnf" <<'CNF'
[root]
basicConstraints = critical, CA:true, pathlen:1
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[intermediate]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[signer]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
subjectAltName = DNS:onecrl.content-signature.mozilla.org
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
CNF

# Each certificate of a request signed by its issuer, at the moments above.
issued() {
    local name="$1" subject="$2" issuer_cert="$3" issuer_key="$4" serial="$5"
    openssl req -new -key "$work/$name.key" -subj "/CN=$subject" -out "$work/$name.csr"
    openssl x509 -req -in "$work/$name.csr" -CA "$issuer_cert" -CAkey "$issuer_key" \
        -set_serial "$serial" -not_before "$from" -not_after "$until" -sha384 \
        -extfile "$work/extensions.cnf" -extensions "$name" -out "$work/$name.pem"
}

openssl req -new -key "$work/root.key" -subj "/CN=a test root of content signatures" \
    -out "$work/root.csr"
openssl x509 -req -in "$work/root.csr" -signkey "$work/root.key" -set_serial 1 \
    -not_before "$from" -not_after "$until" -sha384 \
    -extfile "$work/extensions.cnf" -extensions root -out "$here/root.pem"
issued intermediate "a test intermediate of content signatures" "$here/root.pem" "$work/root.key" 2
cp "$here/signer.key" "$work/signer.key"
issued signer "onecrl.content-signature.mozilla.org" "$work/intermediate.pem" \
    "$work/intermediate.key" 3
cat "$work/signer.pem" "$work/intermediate.pem" > "$here/chain.pem"
