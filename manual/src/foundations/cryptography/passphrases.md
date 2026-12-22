---
type: explanation
---

# Passphrases and key stretching

A key of 256 random bits cannot be guessed, but nobody can remember one.
What people remember is a passphrase, and a passphrase is guessable: the
words people choose are few compared with the numbers a key can be. Key
stretching turns a passphrase into a key in a way that makes every guess
expensive. This page explains how much a passphrase is worth, how attackers
guess, what a salt does, how scrypt and Argon2id make guessing slow and
costly in memory, and what no stretching can fix.

This page builds on [What cryptography gives](what-cryptography-gives.md)
and [Hashes and hash trees](hashes-and-hash-trees.md).

## How much a passphrase is worth

The strength of a secret chosen at random is its *entropy*: the base-2
logarithm of the number of equally likely choices. A key of 256 random
bits has 256 bits. A passphrase has as many bits as the process that chose
it, not as many as its length suggests:

| Chosen how | Choices | Entropy |
| --- | --- | --- |
| 8 random lowercase letters | 26^8 | about 38 bits |
| 12 random lowercase letters | 26^12 | about 56 bits |
| 4 words drawn by dice from a list of 7776 | 7776^4 | about 52 bits |
| 6 words drawn the same way | 7776^6 | about 78 bits |
| A word, a capital and a digit chosen by a person | a few million | about 22 bits |

The last line is the usual case. People choose words, names and dates, and
attackers' guessing programs try those first, in the order people use them,
from lists of billions of passphrases leaked from real services.

## Online and offline guessing

An attacker can guess in two places.

- **Online**, against a running service that checks each guess. The service
  limits the rate, locks out, alarms, and a few dozen guesses a minute make
  even a weak passphrase last.
- **Offline**, against a copy of something the passphrase opens: a stolen
  vault, an encrypted key file, a database of password hashes. The
  attacker guesses as fast as their hardware allows, with nobody watching.
  A single graphics card computes billions of SHA-256 hashes a second, so a
  passphrase of 38 bits hashed once falls in minutes.

Key stretching is about offline guessing. Its aim is to make the work of
one guess so large that even a moderately weak passphrase takes years.

## Salt

A *salt* is a random value, unique to each vault or account, mixed into the
derivation and stored beside the result in the clear. It is not secret. It
does two things:

- It makes precomputation useless. Without a salt, an attacker can hash a
  dictionary once and look up every stolen hash in the table. With a salt,
  the table would have to be computed for every salt anew.
- It makes every target separate. Two people with the same passphrase get
  different keys, and cracking one says nothing about the other.

A salt of 128 bits from a secure generator is never repeated in practice.

## Making each guess expensive

{{#diagram passphrases}}

The first answer was to repeat a hash many times. PBKDF2 (RFC 8018) applies
HMAC thousands or hundreds of thousands of times. It slows each guess by
that factor, for the defender and the attacker alike. Its weakness is that
it needs almost no memory, and graphics cards and custom chips have
thousands of small cores that each run it in parallel, far more cheaply per
guess than a defender's processor.

### Memory-hard functions

The next answer was to require a large amount of memory for every guess.
Memory is costly in the same way for everyone, and a chip with thousands of
cores cannot give each of them hundreds of megabytes.

**scrypt**, by Colin Percival (2009), specified in RFC 7914, fills a
memory buffer with pseudorandom blocks and then reads them in an order that
depends on their contents, so the whole buffer has to be kept. Its
parameters:

- `N`, the cost: the number of blocks, a power of two;
- `r`, the block size factor: each block is 128 times `r` bytes;
- `p`, the parallelism: independent runs whose results are combined.

The memory needed is 128 times `N` times `r` bytes: `N` = 2^14 and `r` = 8
use 16 MiB.

**Argon2** won the open Password Hashing Competition in 2015 and is
specified in RFC 9106. Its variant **Argon2id** reads memory in a fixed
order for the first half of its first pass, which resists attacks that
watch the timing of memory access, and in a data-dependent order after,
which resists trading memory for computation. Its parameters are named
directly:

- `m`, the memory in kibibytes;
- `t`, the number of passes over the memory;
- `p`, the number of lanes that run in parallel.

RFC 9106 recommends two settings: 2 GiB of memory with one pass where a
machine can afford it, and 64 MiB with three passes where it cannot. The
right setting is found by measuring: as much memory as the smallest machine
that must open the key can spare, at a time a person accepts waiting, often
about a second.

### The parameters travel with the result

A stretched key is stored with everything needed to derive it again: the
function, its version, its parameters and its salt. The *PHC string
format* writes them as one line:

```text
$argon2id$v=19$m=131072,t=3,p=4$<salt in base64>
```

This lets the cost be raised later for new vaults while old ones still
open. It also gives an attacker who can change the file a lever: lowering
the parameters to nothing. A reader therefore holds parameters read from a
file to a floor, and refuses anything below it.

## What makes a good passphrase

NIST's guidance on authentication, Special Publication 800-63 part B, reflects what was learned
the hard way:

- **Length counts, composition rules do not.** A rule asking for a capital,
  a digit and a symbol makes people write `Password1!`; a long passphrase of
  random words is both stronger and easier to remember.
- **Check against known passphrases.** A passphrase from a list of leaked
  ones is refused, whatever its length.
- **No forced periodic changes.** Changes on a schedule lead to predictable
  variations; a passphrase is changed when there is reason to think it is
  known.

## Caveats

- **Stretching multiplies, it does not transform.** A cost of one second per
  guess turns 22 bits into about 48 days of one machine's work; a well
  funded attacker has many machines. A weak passphrase stays weak.
- **Memory has to be there.** A cost the smallest machine cannot afford
  means a key that cannot be opened. Parameters are set for the weakest
  machine that must open the key, and an upper limit on what a file may
  ask for stops a changed file from occupying a machine for hours.
- **Stretching protects at rest only.** A passphrase caught by a keylogger,
  or a key read from a running machine's memory, needs no guessing.
- **The salt is not a secret,** and does not make a weak passphrase strong.

## Where atomos uses it

- The key that opens a vault from a typed passphrase is stretched with
  Argon2id at 128 MiB of memory, three passes and four lanes, with a
  128-bit salt of its own; the parameters are stored in the vault in the
  PHC format and refused below RFC 9106's second recommendation, 64 MiB and
  three passes, as [Trust and keys](../../concepts/trust-and-keys.md)
  explains and [Keep a secret](../../get-started/keep-a-secret.md) shows.
- An administrator's personal key is kept in an encrypted PKCS #8 file
  whose key is derived by scrypt with `N` = 2^14, `r` = 8 and `p` = 64, and
  its passphrase is held to the password policy's standard: fifteen
  characters at least, already in Unicode's normal form, not on the list
  of compromised passwords every release ships, as
  [Manage administrators and the recovery key](../../guides/users/manage-administrators.md)
  describes.
- A passphrase is the start of a chain of keys, not the key that encrypts
  the data: it opens a key that is random, so that changing it rewraps one
  key and nothing else.

## Specifications

- [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106), *Argon2 Memory-Hard
  Function for Password Hashing and Proof-of-Work Applications*
- [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914), *The scrypt
  Password-Based Key Derivation Function*
- [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018), *PKCS #5 --
  Password-Based Cryptography Specification Version 2.1*, PBKDF2 and PBES2
- [NIST SP 800-63 part B](https://pages.nist.gov/800-63-4/sp800-63b.html),
  *Digital Identity Guidelines, Authentication and Lifecycle Management*
- [The PHC string format](https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md),
  how a stretched key's function and parameters are written

## Related

- [Authenticated encryption](authenticated-encryption.md), which the
  stretched key then opens
- [Public keys and key agreement](key-agreement.md)
- [Encryption at rest](../storage/encryption-at-rest.md)
