---
type: explanation
---

# Digital signatures

A message authentication code proves that data comes from someone who holds
a shared key, but everyone who can check it could also have made it. A
digital signature can be checked by anyone who has the signer's public
key, and made only by the holder of the private key. This page explains how
signatures work, what exactly a valid signature proves, what it does not
prove although it is often taken to, and which signature schemes are in use
and why.

This page builds on [Hashes and hash trees](hashes-and-hash-trees.md) and
[Public keys and key agreement](key-agreement.md).

## Signing and verifying

A signature scheme has three operations:

- **Key generation** makes a key pair: a private *signing key* and a public
  *verification key*.
- **Signing** takes the signing key and a message and gives a signature, a
  short string of bytes.
- **Verifying** takes the verification key, the message and the signature,
  and answers *valid* or *invalid*.

{{#diagram signatures}}

The scheme is secure if nobody without the signing key can produce a
signature that verifies for any message the key holder did not sign, even
after seeing the key holder's signatures on as many other messages as they
like. This property is called *existential unforgeability*.

Schemes sign a hash of the message rather than the message itself, so a
signature over a disk image of gigabytes is as short and as fast to check
as one over a word. The signature is then as strong as the hash: a
collision in the hash would let one signature serve two messages.

## What a valid signature proves

A signature that verifies under a public key proves exactly this:

> Someone who held the private key that matches this public key signed
> these exact bytes.

Each part of that sentence matters.

- **"These exact bytes."** One bit changed and the signature fails. But the
  bytes have to be the bytes the verifier sees: a format with two ways of
  writing the same thing, or a signature that covers part of a file while
  the rest is read too, leaves room for an attacker.
- **"Someone who held the private key."** Not a person, not a name: a key.
  Whose key it is has to be established separately, by a fingerprint
  compared in person, a certificate or a list the verifier already trusts.
  A signature checked against a key an attacker supplied proves only that
  the attacker signed.
- **"Signed."** A key signs whatever it is given. Software that signs
  automatically, or a person who signs what a tool shows them without
  reading it, gives a valid signature on anything.

## What a signature does not prove

- **When.** A signature carries no time unless the signed message contains
  one. A signature made last year looks exactly like one made today.
- **That the message is current.** An old message with a valid signature
  stays valid forever. An attacker who keeps an old signed update can offer
  it later, to bring back a version with a known flaw. Signed data that
  must be current therefore carries a version that only rises, or an expiry
  date, under the signature.
- **That the key was not stolen.** A stolen key signs as well as its owner.
  Revocation -- telling verifiers to stop trusting a key -- only works for
  verifiers who learn of it.
- **That the content is good.** A signature proves where something came
  from, not that it is correct or harmless.
- **What it was meant for.** The same bytes may mean different things in
  two protocols. Good formats sign a *context* with the message, a
  namespace or a label, so that a signature made for one purpose cannot be
  used for another.

## The schemes in use

### RSA

RSA (1977) signs by raising a padded hash to the private exponent modulo
the product of two large primes. Its security rests on factoring that
product. It needs large keys -- 2048 bits for 112-bit security, 3072 for
128 -- and its padding has to be done right. PKCS #1 version 1.5, still
widespread, and the newer PSS are both in RFC 8017. RSA remains where
older standards require it, firmware among them.

### ECDSA

ECDSA signs on an elliptic curve such as P-256 or P-384 (FIPS 186-5). Its
keys and signatures are short. It needs a fresh secret random number for
every signature, and if that number is ever reused, or even partly
predictable, the private key can be computed from two signatures. Sony's
games console lost its signing key this way in 2010, because the number
was the same every time. RFC 6979 removes the danger by deriving the number
from the key and the message, *deterministically*.

### Ed25519

Ed25519, specified in RFC 8032, is a signature on a form of Bernstein's
curve. It was designed to avoid ECDSA's pitfalls: it is deterministic by
construction, takes the same time whatever the key, and has a public key
of 32 bytes and a signature of 64 bytes at about 128-bit security. OpenSSH,
Git, WireGuard's tooling and most new protocols use it.

### ML-DSA

ML-DSA, the module-lattice-based signature algorithm, is NIST's
post-quantum signature, FIPS 204 of 2024, based on the CRYSTALS-Dilithium
design. A quantum computer that breaks RSA, ECDSA and Ed25519 is not known
to break it. Its sizes are larger:

| Scheme | Security category | Public key | Signature |
| --- | --- | --- | --- |
| Ed25519 | about 128 bits, classical | 32 bytes | 64 bytes |
| ECDSA P-384 | about 192 bits, classical | 97 bytes | about 104 bytes |
| ML-DSA-65 | NIST category 3 | 1952 bytes | 3309 bytes |
| ML-DSA-87 | NIST category 5 | 2592 bytes | 4627 bytes |

### Hybrid and composite signatures

ML-DSA is young, and young schemes have broken before, as
[Post-quantum cryptography](post-quantum.md) recounts. So a careful signer
signs with two schemes, a classical one and a post-quantum one, and the
verifier requires both. The result stays unforgeable as long as either
scheme holds. A *composite* signature packs the two into one signature and
one key, specified so that neither half can be stripped off and passed as a
signature of its own.

## Caveats

- **The verification key must be obtained honestly.** Every guarantee on
  this page depends on it.
- **Rollback.** Signed data without a rising version or an expiry can be
  replayed.
- **Key storage decides everything.** A signing key in a file is as safe
  as the file. Keys that sign rarely and matter much -- a release key, a
  firmware key -- are kept offline or in hardware that signs without ever
  giving the key out.
- **One format, one reading.** Verifier and signer must agree on exactly
  which bytes are signed; ambiguity in parsing has broken signature
  checks in package managers and certificate validators alike.
- **Classical signatures fall to a quantum computer.** The danger is less
  urgent than for encryption -- a signature has to be forged at the time it
  is checked -- but keys that live for decades, such as roots of trust,
  need post-quantum protection early.

## Where atomos uses it

- Every release lists the SHA-256 of its files, and the list carries two
  signatures, one by an Ed25519 key and one by an ML-DSA-87 key; both must
  verify, as [Verify a release](../../releases/verify-a-release.md) shows.
  The owner has decided that every atomos signature becomes the composite
  of ML-DSA-87 and ECDSA P-384; that is planned.
- An update's manifest is signed by one of the project's administrators,
  names the machine, carries a version that only rises and expires after
  30 days, so that an old signed update cannot be pushed again, as
  [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  explains.
- Administrators sign their admissions and the project's Git commits with
  their personal Ed25519 key, in OpenSSH's signature format with a
  namespace for each purpose, as
  [Manage administrators and the recovery key](../../guides/users/manage-administrators.md)
  describes.
- The firmware checks the signature on the boot image with the machine's
  Secure Boot keys, which the firmware standard requires to be RSA, as
  [Manage Secure Boot keys and the TPM policy](../../guides/secrets/manage-secure-boot-keys.md)
  explains.

### Tokens another party signs

Some signatures atomos does not make but checks. The tokens and requests
that atomos's own services accept -- an ACME client's request, a device's
key inside its TPM, and later the keys of a web app or an authenticator
that signs in to atomos Identity -- follow a protocol atomos chooses, so
atomos checks them only by a short, closed list of schemes, the one the
key names, and only in that scheme's one encoding:

| Scheme | Where atomos checks it | Why this scheme |
| --- | --- | --- |
| ECDSA P-384 with SHA-384 | a JSON Web Signature of ES384: an ACME request of an account key on P-384 | atomos's one classical curve |
| ECDSA P-256 with SHA-256 | a JSON Web Signature of ES256: an ACME request of a device's account key, and of any ACME client's account key on P-256 | a key inside a TPM signs with what the TPM offers; RFC 8555 lets an ACME client choose P-256 |
| HMAC-SHA-256 | a JSON Web Signature of HS256: ACME's External Account Binding | a MAC both ends share, the policy's one MAC |

A header that names any other algorithm, `none` among them, is refused
before any key is tried, and a signature is checked only by the key whose
algorithm its header names. A P-256 key that another party publishes
outside ACME -- in a key set of a web app, say -- is set aside, not
checked by.

A document another party signs -- one of the EU's trusted lists, a
certificate another authority issued -- is different: atomos cannot
choose how it was signed, so it checks it with every scheme in common
use, RSA and P-521 among them, from a floor of strength up. Both checks run
through the same code, which is told which of the two it is checking, so
a token is never accepted by the longer list.

The one-time codes an authenticator app
shows are HOTP and TOTP over HMAC-SHA-256 or HMAC-SHA-512; atomos takes
a code at most one 30-second step away from the present, and only once.

## Specifications

- [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final), *Digital
  Signature Standard*, ECDSA, EdDSA and RSA
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
  *Module-Lattice-Based Digital Signature Standard*, ML-DSA
- [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), *Edwards-Curve
  Digital Signature Algorithm (EdDSA)*
- [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979), *Deterministic Usage
  of DSA and ECDSA*
- [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017), *PKCS #1 -- RSA
  Cryptography Specifications Version 2.2*
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), *JSON Web
  Signature (JWS)*, and [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518),
  *JSON Web Algorithms (JWA)*
- [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238), *TOTP: Time-Based
  One-Time Password Algorithm*
- [Composite ML-DSA](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/),
  the IETF's composite signatures of ML-DSA with a classical scheme

## Related

- [Hashes and hash trees](hashes-and-hash-trees.md)
- [Certificates and TLS](certificates-and-tls.md), signatures that bind a
  key to a name
- [Post-quantum cryptography](post-quantum.md)
- [UEFI Secure Boot](../boot/uefi-secure-boot.md), signatures the firmware
  checks
