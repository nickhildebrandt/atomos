---
type: explanation
---

# Authenticated encryption

Encryption keeps data secret, but secrecy alone is not enough: an attacker
who cannot read a message can often still change it in a way that changes
its meaning. Authenticated encryption keeps data secret and detects every
change to it, in one operation with one key. This page explains symmetric
ciphers, why encryption without authentication is dangerous, how an
authenticated cipher works, and why the one rule it asks of you -- never
use a nonce twice with the same key -- matters so much.

This page builds on [What cryptography gives](what-cryptography-gives.md)
and [Hashes and hash trees](hashes-and-hash-trees.md).

## Symmetric ciphers

A symmetric cipher encrypts with a key and decrypts with the same key. Two
kinds are in use.

A **block cipher** turns a block of fixed size into another block of the
same size, under a key, in a way that cannot be told from a random
permutation by anyone without the key. The block cipher of today is AES,
the Advanced Encryption Standard: the Rijndael design by Joan Daemen and
Vincent Rijmen, chosen by an open NIST competition and published as
FIPS 197 in 2001. It works on blocks of 128 bits with keys of 128, 192 or
256 bits. Most processors of today compute it in hardware, in constant
time.

A **stream cipher** produces from a key and a nonce a long stream of bits
that looks random, the *keystream*, and adds it to the message bit by bit
(exclusive or). ChaCha20, designed by Daniel Bernstein, is the one in wide
use. It is fast in software and has no table lookups, so it runs in
constant time on processors without AES hardware.

### Modes and the nonce

A block cipher alone encrypts one block. To encrypt a message of any
length it is used in a *mode*. The naive mode, encrypting each block on its
own (ECB), gives the same ciphertext for the same block, so patterns in the
data survive into the ciphertext. Every safe mode therefore mixes in a
value that differs for every message: a *nonce*, a number used once.

Counter mode (CTR) shows the idea most clearly. It encrypts the nonce
followed by a counter -- nonce and 1, nonce and 2, and so on -- and uses the
result as a keystream. Encrypting the same message twice with different
nonces gives two unrelated ciphertexts. A nonce need not be secret; it is
sent with the ciphertext. It must only never come twice under one key.

## Encryption is not integrity

A stream cipher, or a block cipher in counter mode, has a property that
surprises people. If an attacker flips a bit of the ciphertext, the same bit
of the decrypted message flips, and nothing notices. An attacker who knows
or guesses part of a message -- a fixed header, an amount at a known place
-- can change it to anything of the same length without knowing the key.
This is called *malleability*, and attacks on real protocols have used it
again and again, from padding oracles to changed bank transfers.

The cure is a *message authentication code*, a MAC: a short value computed
from the message and a key, which changes unpredictably with every bit of
the message. A receiver computes it again and refuses the message if it
does not match. Combining a cipher and a MAC correctly is subtle: the MAC
has to cover the ciphertext, the nonce and everything else that gives the
message its meaning, and it has to be checked before anything is
decrypted. *Encrypt-then-MAC* is the safe order, and authenticated
encryption builds it in.

## Authenticated encryption with associated data

An authenticated cipher, AEAD for *authenticated encryption with
associated data*, does both in one operation with one key. RFC 5116 gives
its interface:

```text
seal(key, nonce, plaintext, associated data)  -> ciphertext and tag
open(key, nonce, ciphertext, tag, associated data) -> plaintext, or refused
```

{{#diagram authenticated-encryption}}

- The **ciphertext** is as long as the plaintext.
- The **tag**, usually 16 bytes, is the MAC over the ciphertext and the
  associated data.
- The **associated data** is authenticated but not encrypted. It binds the
  ciphertext to its context, such as the name of an entry, a record's position, a protocol's
  header. A value sealed for one name and copied to another fails to open,
  because the name it is opened with is not the name it was sealed with.
- **Opening is all or nothing.** If one bit of the ciphertext, the tag, the
  nonce or the associated data differs, open returns nothing but the
  refusal. A good implementation never hands out a decrypted byte before
  the tag has been checked.

Two AEADs cover nearly all use today:

| Cipher | Key | Nonce | Tag | Specification |
| --- | --- | --- | --- | --- |
| AES-GCM | 128 or 256 bits | 96 bits | 128 bits | NIST SP 800-38D |
| ChaCha20-Poly1305 | 256 bits | 96 bits | 128 bits | RFC 8439 |
| XChaCha20-Poly1305 | 256 bits | 192 bits | 128 bits | an IETF draft |
| AES-GCM-SIV | 128 or 256 bits | 96 bits | 128 bits | RFC 8452 |

AES-GCM and ChaCha20-Poly1305 both encrypt in counter mode and compute
their tag with a polynomial over a secret key derived from the cipher key,
GHASH for GCM and Poly1305 for ChaCha20. TLS 1.3, WireGuard and SSH use them.

## A nonce used twice

The one rule of an AEAD is that a key never sees the same nonce twice. What
happens when it does is worse than most people expect.

- **Secrecy fails.** With the same key and nonce, counter mode makes the
  same keystream. Adding two ciphertexts cancels it and leaves the two
  plaintexts added together, from which known or guessable parts reveal
  the rest.
- **Integrity fails too.** For GCM and Poly1305, two messages under one
  nonce give an attacker enough to compute the secret authentication key.
  From then on they can forge a valid tag for any message under that nonce.
  Antoine Joux called this the *forbidden attack* in 2006, and researchers
  found it in live HTTPS servers in 2016.

How the nonce is chosen is therefore a design decision of its own:

- **A counter** never repeats, but only as long as its state is never lost
  or copied: a virtual machine restored from a snapshot, or two servers
  sharing a key, repeat counters.
- **A random nonce** needs no state, but 96 bits are few. By the birthday
  bound, after about 2^32 messages under one key the chance of a repeat
  becomes too large to accept, which is why SP 800-38D limits a GCM key
  with random nonces to 2^32 messages.
- **A longer nonce**, XChaCha20's 192 bits, makes random nonces safe for
  any number of messages one key is ever likely to see.
- **A misuse-resistant cipher**, AES-GCM-SIV, computes its internal nonce
  from the message itself. A nonce repeated by mistake then reveals only
  whether the same message was sealed twice under it, and nothing else.

## Caveats

- **Replay is not detected.** An AEAD proves that a message was sealed by a
  key holder, not that it is new. An old message, or an old copy of a whole
  file, opens as well as it did. Protocols add sequence numbers; files need
  versions kept somewhere else.
- **Length is not hidden.** The ciphertext is as long as the plaintext, so
  the length of a password or the size of a file shows. Padding hides it
  where it matters.
- **Keys wear out.** Every AEAD has limits on how much data one key may
  seal, given in its specification; long-lived connections change keys
  before they reach them.
- **A short tag is a weak tag.** Truncating the tag below 128 bits, which
  some protocols allow, makes forgeries more likely.
- **The key has to come from somewhere.** An AEAD protects data under a
  key both sides hold; how they come to hold it is the subject of
  [Public keys and key agreement](key-agreement.md) and
  [Passphrases and key stretching](passphrases.md).

## Where atomos uses it

- Every value in the vault is sealed with AES-256-GCM-SIV under a random
  96-bit nonce, its entry's name bound as associated data, as
  [Trust and keys](../../concepts/trust-and-keys.md) explains. The cipher
  was chosen because it stays safe when the same random nonce comes up
  twice. The file's last line is no AEAD but a MAC, its tag, as
  [Hashes and hash trees](hashes-and-hash-trees.md) explains.
- A WireGuard tunnel encrypts every packet with ChaCha20-Poly1305, its
  counter as the nonce, as [Connect sites and devices with WireGuard](../../guides/networking/connect-with-wireguard.md)
  sets up.
- atomos's TLS clients speak TLS 1.3 with its 256-bit suites alone. Where
  the project declares an exception for a server that speaks only TLS 1.2,
  they accept only suites that agree their key by elliptic-curve
  Diffie-Hellman and encrypt with AES-256-GCM or ChaCha20-Poly1305.
- An encrypted ZFS dataset seals its blocks with an AEAD and keeps the tag
  with each block, which is what lets a backup carry them unread, as
  [Backups](../../concepts/backups.md) describes.

## Specifications

- [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final), *Advanced
  Encryption Standard (AES)*
- [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final),
  *Galois/Counter Mode (GCM) and GMAC*
- [RFC 5116](https://www.rfc-editor.org/rfc/rfc5116), *An Interface and
  Algorithms for Authenticated Encryption*
- [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439), *ChaCha20 and
  Poly1305 for IETF Protocols*
- [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452), *AES-GCM-SIV --
  Nonce Misuse-Resistant Authenticated Encryption*
- [Joux, *Authentication Failures in NIST version of
  GCM*](https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/joux_comments.pdf),
  2006, the forbidden attack

## Related

- [What cryptography gives](what-cryptography-gives.md)
- [Public keys and key agreement](key-agreement.md), where the shared key
  comes from
- [Encryption at rest](../storage/encryption-at-rest.md), authenticated
  encryption applied to a disk
- [Tunnels and WireGuard](../networking/tunnels-and-wireguard.md)
