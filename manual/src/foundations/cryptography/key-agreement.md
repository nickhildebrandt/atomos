---
type: explanation
---

# Public keys and key agreement

A symmetric cipher needs both sides to hold the same key, and for most of
the history of cryptography that key travelled by courier. Public-key
cryptography lets two parties who have never met agree on a secret key
while an eavesdropper reads every word they exchange. This page explains
how key agreement works, why it must be authenticated, how one shared
secret becomes many keys, and how the same idea encrypts a file for
several recipients at once.

This page builds on [What cryptography gives](what-cryptography-gives.md)
and [Authenticated encryption](authenticated-encryption.md).

## A secret agreed in public

In 1976 Whitfield Diffie and Martin Hellman published a way for two parties
to agree on a secret over a public channel. It rests on an operation that is
easy to do and practically impossible to undo. In its modern form on an
elliptic curve, the operation is *scalar multiplication*: a point G on the
curve, fixed and public, added to itself a times gives a point A. Computing
A from a and G is fast; finding a from A and G -- the *discrete logarithm*
-- takes, for a curve of 256 bits, about 2^128 operations.

{{#diagram key-agreement}}

1. Alice chooses a random number a, her *private key*, and computes her
   *public key* A from it. Bob does the same with b and B.
2. They send each other their public keys, in the open.
3. Alice multiplies Bob's public key by her private number; Bob multiplies
   Alice's by his. Both arrive at the same point, because a times b times G
   is b times a times G.

An eavesdropper sees A and B, but computing the shared point from them
needs a or b. The shared point is the *shared secret*, and neither side
ever sent it.

### X25519

X25519, Daniel Bernstein's function of 2006 specified in RFC 7748, is the
key agreement most new protocols use. A private key and a public key are
each 32 bytes, the security is about 128 bits, and the function was
designed so that a straightforward implementation is also a safe one: it
takes the same time whatever the key, accepts any 32 bytes as a public key,
and fixes a few bits of every private key ("clamping") so that the
subtle attacks on other curves do not apply.

Other key agreements in use are ECDH over NIST's curves P-256 and P-384,
which governments and browsers have long required, and the original
Diffie-Hellman over the integers modulo a large prime, which needs keys of
3072 bits for 128-bit security. RSA, the other classical public-key
system, can carry a key from one side to the other by encrypting it to the
receiver's public key, but that gives no forward secrecy (below) and is
gone from TLS 1.3.

## The man in the middle

Key agreement alone proves nothing about *who* the other side is. An
attacker who sits between Alice and Bob can agree one key with Alice,
pretending to be Bob, and another with Bob, pretending to be Alice, and
pass everything on, reading it all. Nothing in the mathematics notices.

So every real protocol authenticates the exchange in one of two ways:

- **Known public keys.** Each side already holds the other's public key,
  taken over in advance by a trusted path. WireGuard works this way: every
  peer is configured with the public keys of its peers.
- **Signatures.** One or both sides sign the exchange with a long-term key,
  and the other checks the signature against a key it trusts, often by a
  certificate. TLS works this way, as
  [Certificates and TLS](certificates-and-tls.md) explains.

## Ephemeral keys and forward secrecy

A key pair made for one exchange and thrown away afterwards is called
*ephemeral*. If both sides use ephemeral keys and authenticate them with
long-term keys, then stealing a long-term key later does not reveal the
keys of earlier sessions: they were agreed with numbers that no longer
exist. This property is *forward secrecy*, and it is why TLS 1.3 allows
only ephemeral key agreement. A recorded conversation stays secret even if
the server's key is stolen the next year.

## From a shared secret to keys

The shared secret is a point on a curve, not a uniformly random key, and
one secret is often needed for several purposes: a key for each direction,
a key for each kind of data. A *key derivation function* turns it into as
many independent keys as needed.

HKDF (RFC 5869), built on HMAC, works in two steps:

1. **Extract** concentrates the shared secret, with an optional salt, into
   one pseudorandom key.
2. **Expand** derives from that key any number of output keys, each for a
   different *info* label: the name of the protocol and the purpose. Two
   labels give two keys that reveal nothing about each other.

Labels are what keep a key made for one purpose out of another: a key
derived for "the runtime vault" and one derived for "the pool" are
unrelated, even though both come from the same secret.

## Encrypting for a recipient

Key agreement also encrypts data to someone who is not online. The sender
makes an ephemeral key pair, agrees a secret with the recipient's long-term
public key, derives a key from it and encrypts. The sender's ephemeral
public key goes with the ciphertext; the recipient combines it with their
private key and derives the same key. This is how `age` and HPKE, the
*Hybrid Public Key Encryption* of RFC 9180, encrypt.

### Envelope encryption

Data that several people must open is not encrypted once per person. It is
encrypted once, under a random *data key*, and the data key is encrypted
for each recipient. This is *envelope encryption*:

{{#diagram key-agreement-envelope}}

- Adding a recipient wraps the data key once more; nothing else changes.
- Removing a recipient means a new data key and all data encrypted again,
  because the removed person may have kept the old data key.
- Changing a recipient's own key touches only their wrapped copy.

## Caveats

- **Unauthenticated agreement is worthless against an active attacker.**
  Every key agreement needs the other side's key checked by something
  trusted: a fingerprint compared, a certificate checked.
- **Check the result.** Some public keys a peer can send make the shared
  secret predictable; RFC 7748 asks that an all-zero shared secret from
  X25519 be refused, and curves such as P-256 need every received point
  checked to lie on the curve.
- **One key, one purpose.** Using the same key pair to sign and to agree
  keys is safe only for constructions analysed for it. The mapping of an
  Ed25519 signing key to an X25519 key, which `age` uses for SSH keys, is
  one such construction; separate keys are simpler to reason about.
- **A quantum computer breaks all of it.** Shor's algorithm finds discrete
  logarithms and factors, so a large enough quantum computer would recover
  the private key from any public key on this page. Traffic recorded today
  could be read then. [Post-quantum cryptography](post-quantum.md) explains
  the remedy.
- **Removing a recipient does not take back what they read.** Envelope
  encryption controls future access, not the past.

## Where atomos uses it

- The vault's file key is wrapped once for each administrator and for the
  recovery key: each administrator's Ed25519 key is mapped to its X25519
  key, an ephemeral key agreement with it gives a shared secret, and
  HKDF-SHA-256 derives the key that wraps the file key, as
  [Trust and keys](../../concepts/trust-and-keys.md) explains. A planned
  change gives each administrator a separate key pair for this, in place of
  the mapping.
- What a machine makes for itself is sealed under keys derived from its
  vault's key by HKDF, one label each.
- WireGuard agrees its keys by X25519 between peers whose public keys
  atomos configures on both sides, as
  [Connect sites and devices with WireGuard](../../guides/networking/connect-with-wireguard.md)
  sets up.
- atomos's TLS clients and servers agree their keys ephemerally, X25519
  combined with ML-KEM first, as [Post-quantum cryptography](post-quantum.md)
  explains.

## Specifications

- [Diffie and Hellman, *New Directions in
  Cryptography*](https://ee.stanford.edu/~hellman/publications/24.pdf),
  1976
- [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748), *Elliptic Curves for
  Security*, X25519
- [NIST SP 800-56A Rev. 3](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final),
  *Pair-Wise Key-Establishment Schemes Using Discrete Logarithm
  Cryptography*
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), *HMAC-based
  Extract-and-Expand Key Derivation Function (HKDF)*
- [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180), *Hybrid Public Key
  Encryption*
- [The age format](https://age-encryption.org/v1), which wraps a file key
  for each recipient

## Related

- [Digital signatures](signatures.md), which authenticate a key agreement
- [Certificates and TLS](certificates-and-tls.md)
- [Post-quantum cryptography](post-quantum.md)
- [Tunnels and WireGuard](../networking/tunnels-and-wireguard.md)
