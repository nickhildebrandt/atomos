# 0037 — The UKI is signed for Secure Boot by atomos itself

**Date:** 2026-10-18 · **Status:** superseded in part; accepted; since
2026-10-19 RSA, PEM and the certificate's fields are OpenSSL's and the DER
is written here, without `ring`, `yasna` and `pem`
([0040](0040-openssl-everywhere.md)) · **Paragraphs:** §3, §4 · [decision
0036](0036-rcgen.md), [Q-137](../planning/decided.md#q-137--secure-boot) ·
**Superseded in part by:** [0040](0040-openssl-everywhere.md) · **Amended
by:** [0368](0368-one-cms-atomos-cryptography-cms.md) (the `SignedData`
written by `atomos-cryptography::cms`)

## Context

Q-137 has the build sign every UKI with the operator's db key. Firmware checks
an Authenticode signature: a hash of the PE image over the ranges the format
names, in Microsoft's `SpcIndirectDataContent`, signed as a PKCS #7
`SignedData` in the image's certificate table. Debian's tool for this,
`sbsign`, is an external command, which §3 does not allow on a build path.

## Decision

**Written here, in two halves, each with what it needs and nothing else.**
`atomos-image`, which already writes the PE, says what a signature covers and
appends the certificate table — no cryptography. `atomos-engine` makes the
signature: SHA-256 with `sha2` and RSA with `ring`, both already in the build,
and two crates `rcgen` already brings into it (decision 0036), named directly
now: **`yasna`**, to write the `SignedData` as DER and read the issuer and
serial number out of the db certificate, and **`pem`**, to read the key and
the certificate. Nothing new is compiled.

The structure follows the format step by step as an implementation that
firmware accepts writes it — the Go one in `go-uefi` (`authenticode` and
`pkcs7`), read for the purpose — and leaves out what the firmware does not
need: no signing time, so that the same image signed twice is the same bytes
(§13). It is held to `sbverify`, which verifies as the firmware does, and in
the acceptance tests to OVMF with Secure Boot enforced: the signed image boots,
and one changed byte of its root filesystem is refused.

*Alternatives:* `sbsign`, an external command (§3); the `cms` and `der` crates
of RustCrypto, several more crates for one structure the DER writer already in
the build writes.

*To drop it:* the format half is one function and one method, the signature
one module (`secure_boot`); `sbverify` and the firmware are what a replacement
would be held to.

*Amended 2026-12-25 by [0368](0368-one-cms-atomos-cryptography-cms.md):*
the `SignedData` and its DER are written by `atomos-cryptography::cms`, the
one CMS of atomos; `secure_boot` hands it the image's hash, the db
certificate and the key, and keeps the ranges, the vouching and its errors.
The bytes are the ones written before the move, and `sbverify` and OVMF hold
them as before.
