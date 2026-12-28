# 0353 -- The composite signature's forms: one context form, one fingerprint, one key file

**Date:** 2026-12-24 · **Status:** accepted 2026-12-24; the cryptography
standard's forms (crypto-policy research §3.2, accepted by the owner
2026-12-13 as binding, Q-409), held against a departing draft by the
coordinator's ruling of 16:50 on the block cryptosig's review (item 4) ·
**Paragraphs:** CONTRIBUTING §4 · roadmap M4.16, M4.31, M14.1 ·
[Q-409](../QUESTIONS.md#settled) · [0074](0074-the-cryptography-crate.md),
[0307](0307-atomos-ledger-the-one-log-engine.md) ·
**Amends:** [0314](0314-the-release-document-a-signed-archive-of-json-and-html.md) (its context, fingerprint and key files)

## Context

`atomos_cryptography::signature` signs everything atomos signs with RFC
10073's composite of ML-DSA-87 and ECDSA P-384 (decision 0074). The
cryptography standard, §3.2, fixes the forms around it: the application
context `atomos/<namespace>/v1`, a key's fingerprint the SHA-512 over its
SubjectPublicKeyInfo, a public key one PEM file of that SubjectPublicKeyInfo,
a signature its raw bytes in `<name>.sig`. The block cryptosig built those
forms (M4.16).

The release document's record, number 0314 in the block docrecords (handed
2026-12-23, newest form 0b1118d30c), described three of them otherwise: its context
`atomos-release-document-v1`, the signer key's fingerprint "SHA-256 of the
composite public key", and "the signer's public key halves under `keys/`"
(`keys/ml-dsa-87.pem`, `keys/ecdsa-p384.pem`).

## Decision

The standard's forms hold for every composite signature atomos makes, the
release document's included:

1. **The context** is `atomos/<kind>/v1`, one for each kind of signed
   object, each a `signature::Namespace`, all of them listed in
   `Namespace::ALL` -- the one table of contexts the release document's
   design asked the cryptography rows for. The release's lists have
   theirs: `atomos/release-sums/v1`, `atomos/release-statement/v1`,
   `atomos/release-checks/v1` (`CHECKS.txt`, which the release signer
   writes and signs; added 2026-12-28 by the block releasedeploy2),
   `atomos/release-bill-of-materials/v1` and `atomos/release-document/v1`
   (the manifest of the release document's archive). A kind not yet built
   (the evidence package, a release document's diff) gets its namespace in
   the same form by the block that builds it.
2. **A key's fingerprint** is SHA-512 over its SubjectPublicKeyInfo's 2710
   bytes of DER (`PublicKey::fingerprint`), 128 lowercase hexadecimal
   digits: it binds the algorithm as well as both keys, and it is the
   digest the standard uses everywhere else (SignedDigest).
3. **A public key is one file**, one PEM block `PUBLIC KEY` of the
   composite SubjectPublicKeyInfo (`PublicKey::to_pem`), never its halves
   apart: RFC 10073 forbids using a component key outside the composite,
   and two files would invite exactly that.
4. **A signature** is its raw bytes in `<name>.sig` beside what it signs
   (`signature::beside`), and in YAML its base64 on one line.

The release document's record is amended to these forms before any code
builds on it (the amendment's text goes with the train that carries
docrecords).

## Alternatives

- **The release document's forms for the release document alone**: a second
  context spelling, a second fingerprint and a second key layout for one
  kind of object, against "the same thing said the same way everywhere";
  a verifier would need both.
- **SHA-256 fingerprints everywhere**: shorter to read aloud, but SHA-256
  resists collisions to 128 bits, below the 192 bits and more the
  composite's halves give; the page's eight-character short code already
  serves reading aloud.

## Consequences

`atomos doc verify` and the README's OpenSSL recipe take one key file and
one fingerprint; the document's page shows the SHA-512 fingerprint. The
release's current key pages (docs/releases.md, two SHA-256 fingerprints of
two key halves) change with the release's switch to the composite
(releasesigner). Reversing would cost one more context form and one more
key layout in `signature` and in every verifier.
