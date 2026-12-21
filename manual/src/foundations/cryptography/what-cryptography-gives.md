---
type: explanation
---

# What cryptography gives

Data that travels over a network or lies on a disk can be read, changed or
made up by anyone who reaches it. Cryptography turns that problem into a
smaller one: instead of protecting all the data, you protect a few short
secrets, the keys. This page explains the three properties cryptography
can give, what a key is and how strong one has to be, why everything
depends on good randomness, and what cryptography cannot do at all.

## Three properties

Every cryptographic tool gives one or more of three properties, and it is
worth asking of each tool which ones.

Confidentiality
: Only those who hold the key can read the data. Encryption gives it. A
  reader without the key sees bytes that tell them nothing but the length.

Integrity
: Any change to the data is detected. A hash gives it against accidents; a
  message authentication code or a signature gives it against an attacker,
  who could otherwise change the data and compute a new hash to match.

Authenticity
: The data comes from whom it claims to. A message authentication code
  proves that it comes from someone who holds a shared key; a signature
  proves that it comes from the holder of one private key, and anybody can
  check it.

Two things often expected of cryptography are not among them. It does not
keep a service *available*: an attacker who cannot read or forge traffic
can still drop it. And it does not hide *who talks to whom, when and how
much*: the addresses, the times and the lengths of encrypted messages
remain visible, and they often say a great deal.

{{#diagram what-cryptography-gives}}

## The tools

The pages that follow explain each tool in turn. In brief:

| Tool | Key | Gives | Example |
| --- | --- | --- | --- |
| Hash function | none | a short fingerprint of any data; integrity where the fingerprint is trusted | SHA-256 |
| Message authentication code | one shared key | integrity and authenticity between holders of the key | HMAC-SHA-256 |
| Authenticated encryption | one shared key | confidentiality, integrity and authenticity | AES-256-GCM, ChaCha20-Poly1305 |
| Key agreement | a key pair each | a shared secret between two parties who met only in public | X25519, ML-KEM |
| Key derivation | a secret to start from | several independent keys from one secret | HKDF-SHA-256 |
| Digital signature | a key pair | integrity and authenticity that anyone with the public key can check | Ed25519, ML-DSA |
| Password hashing | a passphrase and a salt | a key from a passphrase, at a cost to every guess | Argon2id, scrypt |

The tools build on each other. A connection protected by TLS agrees a
secret by key agreement, derives keys from it by key derivation, encrypts
with authenticated encryption and proves the server's identity with a
signature over a hash of everything said so far.

## Keys

A key is a secret number, chosen at random, that a tool takes as input. In
1883 Auguste Kerckhoffs set down the principle that a system must stay
secure when everything about it but the key is known to the enemy. Modern
cryptography follows it strictly: the algorithms are published and studied
for years, and the key is the only secret. An algorithm whose safety rests
on nobody knowing how it works is not trusted, because that secret is lost
the moment one copy of the program is.

### Symmetric and asymmetric

A *symmetric* tool uses one key for both sides: the same key encrypts and
decrypts, or computes and checks a code. Both sides must hold it, so it
has to reach them over a channel already safe.

An *asymmetric*, or public-key, tool uses a pair of keys made together. The
*private key* stays with its owner; the *public key* may be shown to
everybody. What one key does, only the other undoes or checks: anyone can
check a signature with the public key, but only the private key makes one.
Public keys solve the problem of getting a symmetric key to someone in the
first place, and in practice the two are combined: a public-key exchange
agrees a symmetric key, which then protects the data, because symmetric
tools are thousands of times faster.

### How strong a key must be

The strength of a tool is given in *bits of security*: a tool with 128 bits
of security needs, as far as anyone knows, about 2^128 operations to break.
That number is far beyond any computer conceivable: a billion machines each
trying a billion keys a second would need more than ten trillion years.

Bits of security are not the same as the length of the key. A symmetric
key of 128 bits gives 128 bits of security, because the best attack is to
try every key. A public key has to be longer, because its mathematical
structure allows shortcuts. NIST's recommendation on key management,
SP 800-57 part 1, compares them:

| Security | Symmetric | Hash, collisions | Elliptic curve | RSA, finite-field |
| --- | --- | --- | --- | --- |
| 112 bits | 3-key 3DES, now withdrawn | SHA-224 | 224-bit curves | 2048 bits |
| 128 bits | AES-128 | SHA-256 | 256-bit curves (P-256, X25519) | 3072 bits |
| 192 bits | AES-192 | SHA-384 | 384-bit curves (P-384) | 7680 bits |
| 256 bits | AES-256 | SHA-512 | 512-bit curves (P-521) | 15360 bits |

NIST counts 112 bits as acceptable until the end of 2030 and asks for 128 bits after it.
A quantum computer would change the table for public keys entirely, as
[Post-quantum cryptography](post-quantum.md) explains.

### The life of a key

A key is created, used, and at some point retired, and each stage has its
risks. SP 800-57 asks that every key have one purpose -- a key that signs
does not also encrypt -- and a *cryptoperiod*, the time after which it is
replaced. A key used for a shorter time protects less data if it leaks.
Where a key protects stored data, retiring it means encrypting the data
again under a new key; where it signs, it means telling every verifier to
trust the new key and no longer the old one. In memory, a key is overwritten
when it is no longer needed, so that a later fault or dump does not reveal
it.

## Randomness

Every key, every salt and every nonce these pages describe is chosen at random,
and the security of all of them rests on the randomness being
unpredictable. A key drawn from a weak generator is as weak as the number of
states the generator can be in, however long the key is. In 2008 Debian's
OpenSSL package was found to seed its generator with little more than the
process identifier, which left about 32 thousand possible keys for every key type and
length; every key made on Debian and Ubuntu for nearly two years had to be
replaced.

A *cryptographically secure* generator is seeded from unpredictable events
the hardware observes, mixes them so that its output cannot be told from
chance, and cannot be wound back to earlier outputs. On Linux, the kernel
provides one through the `getrandom` system call; it blocks only until it
is first seeded at boot and never runs dry afterwards. RFC 4086 describes
what makes a source of randomness good enough, and NIST SP 800-90A the
generators themselves.

## What cryptography does not give

Cryptography moves the problem; it does not remove it.

- **The key has to be kept.** A key on a machine an attacker controls is
  the attacker's. Cryptography protects data from someone who does not
  hold the key, never from someone who does.
- **The public key has to be the right one.** A signature checked against
  an attacker's public key proves the attacker signed. Knowing which public
  key belongs to whom is a problem of its own, which certificates and
  pinned fingerprints solve, as [Certificates and TLS](certificates-and-tls.md)
  explains.
- **The endpoints see everything.** Encryption protects data between two
  points; at each point it is in the clear.
- **Correct algorithms can be implemented wrongly.** Most real breaks are
  not of the mathematics but of the code: a comparison that takes longer
  the more bytes match, a nonce used twice, a check left out.

## Caveats

- **Do not design your own.** A new scheme or a new combination of known
  ones is broken far more often than it holds; the tools in the table are used in
  the forms their specifications give, with the parameters they recommend.
- **Side channels.** Time, power use and cache behaviour can reveal a key
  while it is used. Good implementations take the same time whatever the
  key, which is called *constant time*.
- **Choice can be an attack.** A protocol that lets the two sides pick an
  algorithm can be pushed to the weakest one both still accept. A system
  that accepts fewer algorithms, each strong, gives an attacker less to
  pick from.
- **Strength ages.** Algorithms and key sizes that are safe now may not be
  in twenty years, through better attacks or new machines. Data that must
  stay secret for decades needs protection chosen for decades.

## Where atomos uses it

- atomos chooses its cryptography in one place, a library of its own on
  Debian's OpenSSL, so that every program uses the same algorithms with the
  same parameters and none chooses its own.
- Every secret of a project is kept in the vault, sealed with authenticated
  encryption under keys only the administrators and the recovery key open,
  as [Trust and keys](../../concepts/trust-and-keys.md) explains.
- What a machine runs is held to signatures and hashes from the firmware
  up, as [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  describes.
- What atomos's cryptography protects, and against whom, is summed up in
  [Security model and hardening](../../concepts/security-model.md).

## Specifications

- [NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final),
  *Recommendation for Key Management*
- [NIST SP 800-90A Rev. 1](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final),
  *Recommendation for Random Number Generation Using Deterministic Random
  Bit Generators*
- [RFC 4086](https://www.rfc-editor.org/rfc/rfc4086), *Randomness
  Requirements for Security*
- [Kerckhoffs, *La cryptographie militaire*](https://www.petitcolas.net/kerckhoffs/),
  1883, the principle that only the key is secret

## Related

- [Hashes and hash trees](hashes-and-hash-trees.md)
- [Authenticated encryption](authenticated-encryption.md)
- [Public keys and key agreement](key-agreement.md)
- [Digital signatures](signatures.md)
