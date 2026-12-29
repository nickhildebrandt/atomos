---
type: explanation
---

# Post-quantum cryptography

Every key agreement and every signature in common use today rests on one of
two problems, factoring large numbers and finding discrete logarithms, and
a large quantum computer would solve both. None exists yet, but encrypted
traffic recorded now can be read whenever one does. Post-quantum
cryptography replaces the vulnerable algorithms with ones built on problems
a quantum computer is not known to solve. This page explains what a quantum
computer would break and what it would not, the algorithms NIST
standardised in 2024, why they are combined with the classical ones, and
what they cost.

This page builds on [Public keys and key agreement](key-agreement.md) and
[Digital signatures](signatures.md).

## What a quantum computer breaks

A quantum computer computes with quantum states that can hold
superpositions of many values, and for a few problems this gives an
enormous advantage.

- **Shor's algorithm** (1994) factors integers and computes discrete
  logarithms in polynomial time. With a large enough, error-corrected
  quantum computer it recovers the private key from the public key of RSA,
  of Diffie-Hellman and of every elliptic-curve scheme, X25519, Ed25519,
  ECDSA and ECDH among them. These break completely; longer keys only postpone it a
  little.
- **Grover's algorithm** (1996) searches an unstructured space of N items
  in about the square root of N steps. Against a symmetric key or a hash
  it halves the bits of security at most, and in practice less, because its
  steps cannot be spread over many machines the way classical guessing can.
  AES-256 and SHA-256 remain secure; AES-128 is weakened but not broken.

So the threat is to public-key cryptography, and the remedy is to replace
key agreement and signatures, not ciphers and hashes.

### Harvest now, decrypt later

Nobody knows when a quantum computer of that size might exist. The danger to key agreement
is already present, though: an adversary can record encrypted traffic
today and decrypt it once a quantum computer is available. Data that must
stay confidential for ten or twenty years is therefore at risk now. This is
why key agreement is being replaced first.

Signatures are less urgent in one way and more in another. A signature has
to be forged when it is checked, so signatures checked only until a quantum
computer exists are safe. But a key that is trusted for decades -- a root
of trust built into hardware, a release key, a firmware key -- has to be
replaced long before, because replacing it takes years.

## The new standards

NIST opened a public competition in 2016, and after three rounds of
analysis by the world's cryptographers published the first standards in
August 2024:

| Standard | Name | Was | Kind | Based on |
| --- | --- | --- | --- | --- |
| FIPS 203 | ML-KEM | CRYSTALS-Kyber | key encapsulation | module lattices |
| FIPS 204 | ML-DSA | CRYSTALS-Dilithium | signature | module lattices |
| FIPS 205 | SLH-DSA | SPHINCS+ | signature | hash functions only |

ML-KEM and ML-DSA rest on the *module learning with errors* problem:
recovering a secret vector from linear equations to which small random
errors have been added. Without the errors the equations are solved in an
instant; with them, no classical or quantum algorithm known does better
than exponential time. SLH-DSA rests only on the security of a hash
function, the most conservative assumption there is, at the price of
signatures of 8 to 50 kilobytes.

### Key encapsulation

ML-KEM is not a key agreement in Diffie-Hellman's sense but a *key
encapsulation mechanism*, a KEM:

1. The receiver makes a key pair and publishes the public key.
2. The sender *encapsulates*: from the public key it computes a random
   shared secret and a *ciphertext* that carries it.
3. The receiver *decapsulates* the ciphertext with the private key and
   obtains the same shared secret.

In TLS the client plays the receiver: it sends an ephemeral ML-KEM public
key in its hello, and the server answers with the ciphertext. The result is
a shared secret of 32 bytes, as with X25519.

### Sizes

The new algorithms are fast, often faster than the classical ones, but
their keys and messages are larger:

| Algorithm | Public key | Ciphertext or signature | Category |
| --- | --- | --- | --- |
| X25519 | 32 bytes | 32 bytes | classical, about 128 bits |
| ML-KEM-768 | 1184 bytes | 1088 bytes | NIST category 3 |
| ML-KEM-1024 | 1568 bytes | 1568 bytes | NIST category 5 |
| Ed25519 | 32 bytes | 64 bytes | classical, about 128 bits |
| ML-DSA-65 | 1952 bytes | 3309 bytes | NIST category 3 |
| ML-DSA-87 | 2592 bytes | 4627 bytes | NIST category 5 |

NIST's *categories* compare an algorithm with the effort of breaking a
symmetric cipher or hash: category 1 with AES-128, category 3 with AES-192,
category 5 with AES-256.

## Hybrids

{{#diagram post-quantum}}

The lattice algorithms have been studied for about two decades, the
classical ones for four. Young algorithms do break. SIKE, one of NIST's
fourth-round candidates for key encapsulation, was broken in 2022 by a
classical computer in about an hour, and Rainbow, a signature finalist,
fell the same year. Implementations break too, and *KyberSlash* in 2024 found
timing leaks in several ML-KEM implementations.

So the practice is to combine a post-quantum algorithm with a classical one,
a *hybrid*, built so that it is secure as long as either part is:

- **For key agreement**, both exchanges run side by side in one handshake,
  and the two shared secrets are concatenated before the key derivation.
  An attacker has to break both to learn the keys. The TLS group
  *X25519MLKEM768* does this with X25519 and ML-KEM-768; it is the default
  of current browsers and of OpenSSL 3.5, and OpenSSH 10 combines the same
  two algorithms by default for its own key exchange. The group
  *SecP384r1MLKEM1024* combines P-384 with ML-KEM-1024, the highest
  level of both.
- **For signatures**, two signatures are made over the same message and
  both are required, either as two separate signatures or as one
  *composite* signature that cannot be split, as
  [Digital signatures](signatures.md) explains.

## Caveats

- **Larger messages.** A TLS ClientHello with an ML-KEM key share no longer
  fits in one packet. Some middleboxes and old servers mishandle it, and a
  client has to be able to fall back. Signatures of several kilobytes weigh
  on certificate chains and on formats with tight limits.
- **Falling back is a choice of the peer, not of an attacker.** TLS 1.3
  signs and MACs the transcript, so an attacker cannot remove the hybrid
  from a handshake both ends support; but a peer that does not support it
  gets the classical group, and that connection has classical strength
  only.
- **Not everything can move yet.** Firmware signatures, TPMs and many
  protocols have no post-quantum algorithm yet, and remain classical until
  their standards change.
- **Maturity.** The mathematics is believed sound but is younger, and the
  implementations are younger still. Hybrids exist because of this.
- **The timing is unknown.** Estimates of when a quantum computer could
  break a 256-bit curve range from a decade to never. Planning for it costs
  bytes; not planning for it can cost every secret recorded until then.

## Where atomos uses it

- The highest level is always asked for. Two atomos machines agree their
  key in SecP384r1MLKEM1024 alone, under TLS 1.3 alone -- with one
  exception: the members of a Kubernetes cluster, whose k3s speaks among
  them as its own Go library chooses, agree X25519MLKEM768; `atomos publish`,
  for one, connects to a machine with a key agreed this way, as
  [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  explains. An atomos client asking a server that is not atomos's offers
  SecP384r1MLKEM1024 and sends a share of X25519MLKEM768, so that a server
  with the middle level answers in one round trip; an atomos server serving
  the outside agrees either hybrid, whichever the visitor sent. No classical
  group is offered or agreed, and TLS 1.2 is not spoken.
- atomos does not fall back. A server or a visitor that offers no
  post-quantum exchange is refused, and the refusal names it, what it
  offered, and the field that would let it in: an exception in the
  project's `cryptographic_exceptions`, named for that one server or site,
  allowing a classical key agreement or TLS 1.2, and held until the project
  acknowledges it. Such an exception is for a system a person chooses -- a
  printer, a foreign storage service, a provider of their own.
- What atomos itself fetches is not an exception. Some servers atomos
  needs have no post-quantum exchange yet -- GitHub, where most of the
  sources a build compiles are released, the download servers of GNU,
  GnuPG and MPFR and SourceForge's mirrors, Docker Hub's and two other container registries, one
  threat feed, and the public certificate authority that issues free
  certificates by ACME. Each is approved in the product with what is
  fetched there and what protects it -- for the sources and images a
  pinned digest or signature, which an older key exchange does not weaken
  -- and is asked with the least it needs: a classical key agreement after
  the post-quantum groups, or TLS 1.2 for the two that speak nothing newer.
  The list, each entry with its reason, is in the source's
  `docs/downloads.md`. Time servers form a category of their own: none
  of the public ones atomos recommends has a post-quantum exchange yet, so
  every time server is asked with a classical key agreement after the
  post-quantum groups, and a check run by atomos's CI says when the first
  recommended one has one.
- WireGuard tunnels, the site links among them, have no post-quantum
  protection yet: their keys are agreed in X25519 alone. A preshared key
  per pair of peers, mixed into the key, is planned to stand in for a
  post-quantum exchange, which WireGuard does not have.
- A release is signed by two keys, an Ed25519 key and an ML-DSA-87 key, and
  both signatures must verify, as [Verify a release](../../releases/verify-a-release.md)
  shows. The owner has decided that every atomos signature becomes the
  composite of ML-DSA-87 and ECDSA P-384; that is planned.
- What cannot move stays classical and is named as such: the Secure Boot
  keys, which the firmware standard fixes to RSA, keys inside a TPM, and
  SSH keys, which stay Ed25519 because OpenSSH has no post-quantum
  signature yet. The internal CA's P-384 key is planned to move to ML-DSA
  once the software on both ends of its certificates supports it.

## Specifications

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
  *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, ML-KEM
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
  *Module-Lattice-Based Digital Signature Standard*, ML-DSA
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), *Stateless
  Hash-Based Digital Signature Standard*, SLH-DSA
- [Hybrid key exchange in TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/),
  how two key agreements are combined in one handshake
- [ECDHE-MLKEM for TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/),
  the group X25519MLKEM768
- [Composite ML-DSA](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/),
  ML-DSA combined with a classical signature

## Related

- [Public keys and key agreement](key-agreement.md)
- [Digital signatures](signatures.md)
- [Certificates and TLS](certificates-and-tls.md)
- [What cryptography gives](what-cryptography-gives.md), the security
  levels these categories compare with
