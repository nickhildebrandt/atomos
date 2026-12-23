# 0036 — The internal CA's certificates are written by rcgen

**Date:** 2026-10-18 · **Status:** superseded 2026-10-19 by
[0040](0040-openssl-everywhere.md): the certificates are OpenSSL's X.509,
over P-384 with SHA-384 (Q-202), the name constraints written as DER here,
and `rcgen` is gone · **Paragraphs:** §4, §6a · [decision
0013](0013-generated-key-material.md),
[Q-134](../planning/decided.md#q-134--the-internal-ca-and-client-certificates)
· **Superseded by:** [0040](0040-openssl-everywhere.md)

## Context

The internal CA (Q-134) is a root and two intermediates, made once by
`atomos vault ca`; later the build signs each person's client certificate
with one of them. That is X.509: certificates in DER, with the extensions a CA
needs — basic constraints with a path length, key usages, extended key usages,
name constraints, key identifiers — signed with ECDSA over P-256, which every
TLS client verifies. `ring`, already in the build, signs and makes keys; it
writes no certificate.

## Decision

**`rcgen` 0.14, with `ring` — the build's own — `pem` and `zeroize`, and
nothing else.** It is the rustls project's X.509 generator; MIT or Apache-2.0;
120 million downloads; 0.14.10 is of 2026-08-28. What it brings that the
build did not have: `yasna`, its DER writer; `pem`; `rustls-pki-types`; and
`time` with its four small crates, the dates a certificate's validity is
written in — which the CA's code names directly as well, for the same dates,
with the `std` feature alone. The lock names `x509-parser` and the parsers beneath it
too: rcgen's `ring` feature asks for a feature of `x509-parser` only where
something else turns `x509-parser` on, and nothing does — none of them is
compiled.

The certificates are held to OpenSSL in the tests: each intermediate verifies
against the root, a leaf under the instance's domain verifies and one outside
it is refused for the name constraints, each intermediate verifies only for
its purpose, and each is good for as long as Q-162 says.

*Alternatives:* RustCrypto's `x509-cert`, `der` and `p256`, a second
implementation of the curve beside `ring`'s and more crates for the same
certificates; OpenSSL through its C library, a second TLS stack in the build
for one command; DER of our own, which §4 does not allow while a maintained,
proven writer exists.

*To drop it:* one module calls it, `atomos-engine`'s `authority`, and the
OpenSSL-held tests are what a replacement would be held to.
