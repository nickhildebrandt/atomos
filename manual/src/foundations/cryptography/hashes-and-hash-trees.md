---
type: explanation
---

# Hashes and hash trees

To know that a file, a package or a whole disk is exactly what it should
be, you need not keep a second copy of it: a short fingerprint is enough,
if nobody can make other data with the same fingerprint. A cryptographic
hash function computes such a fingerprint. This page explains what a hash
function promises, what it proves and what it does not, and how a hash
tree lets a machine check one block of a large disk without reading the
rest.

This page builds on [What cryptography gives](what-cryptography-gives.md).

## A fingerprint of any data

A hash function takes input of any length -- a word, a package, a disk
image of many gigabytes -- and computes from it a value of fixed length,
the *hash*, also called the *digest*. SHA-256, the hash function most of
this manual names, gives 256 bits, written as 64 hexadecimal digits:

```text
SHA-256("atomos") = c55f6f376edb286ab5ca380226baf311a018706ce1f73a5566bc88c49c7ea1c3
SHA-256("Atomos") = 17a185e4d700aecc6446d3f1975aa276d1aa7e948c0b358f986b3c6805ad58f1
```

The function is public and has no key: anybody computes the same hash from
the same input. What makes it cryptographic is that it is practically
impossible to work backwards or to find two inputs that meet. Its
specification names three properties:

Preimage resistance
: Given a hash, nobody can find an input that has it. For SHA-256 this
  costs about 2^256 attempts.

Second-preimage resistance
: Given one input, nobody can find a different input with the same hash.
  This is what stops an attacker from replacing a package with another
  that matches the package's published hash. It also costs about 2^256
  attempts.

Collision resistance
: Nobody can find *any* two inputs with the same hash. This is easier for
  an attacker, who may choose both inputs: by the *birthday bound*, among
  about 2^(n/2) random inputs two share a hash of n bits. So SHA-256 gives
  128 bits of security against collisions, which is why a 256-bit hash is
  paired with 128-bit keys.

A good hash also changes completely when one bit of its input changes, as
the two lines of the example show; nothing of the input can be read from it.

## A short history

Hash functions have failed before, and the failures show which property
matters.

- **MD5** (1992) gives 128 bits. Xiaoyun Wang's team published collisions
  in 2004, and in 2008 researchers used them to make a certificate
  authority certificate that a real authority had never signed. MD5 must
  not be used where an attacker chooses input.
- **SHA-1** (1995) gives 160 bits. A practical collision, two different
  PDF files with one hash, was published in 2017 as *SHAttered*, and a
  *chosen-prefix* collision, more useful to an attacker, in 2020.
- **SHA-2** (2001), the family of SHA-224, SHA-256, SHA-384 and SHA-512,
  is specified in FIPS 180-4. No attack comes anywhere near its claimed
  strength.
- **SHA-3** (2015), FIPS 202, was chosen by an open competition as a
  reserve built in an entirely different way, so that a break of SHA-2
  would not break both.

In every case preimage resistance held long after collision resistance
fell. A system that only needs second-preimage resistance -- checking a
file against a hash published before an attacker could influence it -- is
safer than one that needs collisions to be impossible.

## What a hash proves

A hash proves that data is identical to the data the hash was computed
from. It proves nothing else. In particular, it does not say who computed
it: an attacker who can change a file can usually change the hash beside it
too. A hash therefore protects only where the hash itself comes from
somewhere the attacker cannot reach:

- signed, so that the hash carries the signer's authority, as a signed list
  of checksums does;
- built into something already trusted, such as the signed command line of
  a boot image;
- kept apart from the data, as a lock file in a project's repository is
  apart from the mirror the packages come from.

### Keyed hashes

A hash with a secret key mixed in proves something more: that the data
comes from a holder of the key. Simply hashing the key followed by the
message is not safe with SHA-256. Its construction, Merkle-Damgard, lets
anyone who knows a hash append data and compute the hash of the longer
message without knowing the key, which is called *length extension*.
HMAC (RFC 2104) avoids this by hashing twice with the key padded in two
different ways. HMAC-SHA-256 is the usual message authentication code
where a protocol does not bring its own. What it computes is called a
*tag*.

## Hash trees

A single hash over a whole disk has one great weakness: to check one block,
you must read and hash every block. A machine that checks its system disk
as it reads it, block by block, needs something better. Ralph Merkle
described it in 1979: a tree of hashes.

{{#diagram hashes-and-hash-trees}}

1. The data is cut into blocks of a fixed size, and each block is hashed.
   These hashes are the leaves of the tree.
2. The leaf hashes are taken in groups, and each group is hashed again into
   one hash of the next level up.
3. This repeats until one hash is left, the *root hash*.

The root hash depends on every block: change one bit of one block and its
leaf changes, so its parent changes, and so on up to the root. Yet to check
one block you only need that block, the hashes along its path to the root
and their siblings. With a tree of fan-out f over n blocks the path has
about log_f(n) levels, so a check costs a handful of hashes instead of a
read of the whole disk.

The numbers of a real system disk show how flat such a tree is. The Linux
kernel's dm-verity, described in [dm-verity](../boot/dm-verity.md), hashes
blocks of 4096 bytes with SHA-256. A hash is 32 bytes, so one block of
hashes holds 128 of them, and each level of the tree is 128 times smaller
than the one below:

| Level | Covers | Size for a 2 GiB system |
| --- | --- | --- |
| Data | 524,288 blocks of 4 KiB | 2 GiB |
| Leaves | 524,288 hashes | 16 MiB |
| Second level | 4096 hashes | 128 KiB |
| Third level | 32 hashes | 4 KiB, one block |
| Root | 1 hash | 32 bytes |

The tree adds less than one per cent to the disk, and a block read for the
first time is checked against at most three blocks of hashes, which stay in
memory once read. Only the 32 bytes of the root have to be trusted, and
those can be signed.

Hash trees are everywhere integrity has to scale. Git names every file,
directory and commit by a hash of its content, so a commit's hash covers
its whole history; Certificate Transparency (RFC 6962) keeps a public log
of every certificate as a tree, so that anyone can prove a certificate is
in the log with a path of a few dozen hashes.

## Caveats

- **The trusted hash must come from somewhere else.** A hash beside the
  data it describes protects against accidents, not against an attacker.
- **A tree needs its levels kept apart.** If a leaf hash and an inner hash
  are computed the same way, an attacker can sometimes present an inner
  node as if it were data, a *second-preimage attack on the tree*.
  RFC 6962 prefixes leaves and inner nodes with different bytes; dm-verity
  mixes a salt into every hash and fixes the tree's shape by its
  parameters.
- **A hash is not encryption.** It hides nothing from someone who can
  guess the input: the hash of a short password is found by trying
  passwords. Passwords need slow, salted functions, as
  [Passphrases and key stretching](passphrases.md) explains.
- **A hash says nothing about time.** An old version of a file, with its
  own correct hash, still matches that hash. Protection against rollback
  needs versions or dates under a signature.
- **Truncated hashes are weaker.** A hash cut to 64 bits gives only 32 bits
  against collisions, which a laptop finds in seconds.

## Where atomos uses it

- Every block of a machine's system is checked against a hash tree whose
  root is on the signed command line of the boot image, as
  [Image-based and stateless](../../concepts/image-based-and-stateless.md)
  and [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  explain.
- The lock list pins every Debian package an image installs by its
  SHA-256, so that a mirror that serves something else is refused, as
  [How a build fetches](../../concepts/how-a-build-fetches.md) describes.
- An update's manifest lists each part with its SHA-256, and the machine
  holds every byte it writes to it.
- The build cache names what it keeps by hashes of everything that went
  into it, as [The build cache](../../concepts/the-build-cache.md)
  explains.
- A release lists the SHA-256 of each of its files in one file, which the
  release key signs, as [Verify a release](../../releases/verify-a-release.md)
  shows.
- Where atomos checks that a file it wrote is the file it reads back -- a
  vault, the journal of a write to a project's files -- the file ends with
  an HMAC-SHA-256 tag. Its key is never the file's own key but one
  HKDF-SHA-256 derives from it for that tag alone, as [Key
  agreement](key-agreement.md) explains of derived keys, so that no key
  serves two purposes.

## Specifications

- [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), *Secure
  Hash Standard*, SHA-1 and the SHA-2 family
- [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final), *SHA-3 Standard*
- [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104), *HMAC -- Keyed-Hashing
  for Message Authentication*
- [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962), *Certificate
  Transparency*, its Merkle tree and audit paths (the same in RFC 9162)
- [Merkle 1987](https://link.springer.com/chapter/10.1007/3-540-48184-2_32),
  *A Digital Signature Based on a Conventional Encryption Function*,
  CRYPTO 1987, the hash tree

## Related

- [What cryptography gives](what-cryptography-gives.md)
- [Digital signatures](signatures.md), which sign a hash rather than the
  data
- [dm-verity](../boot/dm-verity.md), the hash tree that checks a system
  disk
