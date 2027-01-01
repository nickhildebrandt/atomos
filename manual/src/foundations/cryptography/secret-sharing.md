---
type: explanation
---

# Secret sharing and thresholds

Some keys are too important for one holder. If one person or one machine
holds the key, its loss loses everything the key opens, and its theft or
misuse gives everything away. Secret sharing splits a secret into shares so
that any k of n holders together can recover it, while fewer than k learn
nothing at all. This page explains how Shamir's scheme achieves that,
with a worked example, what it does not protect against, and how threshold
schemes go further.

This page builds on [What cryptography gives](what-cryptography-gives.md).

## Two problems, one answer

A key held by one holder has two weaknesses that pull in opposite
directions:

- **Loss.** The holder dies, leaves, forgets, or the disk breaks. Copies
  protect against loss.
- **Theft and misuse.** The holder is careless or dishonest, or is forced.
  Every copy is one more chance of theft.

Splitting the key so that *all* of n holders are needed, by giving each a
random value and the last one the key minus all the others, protects
against theft but makes loss of any single share fatal. A *threshold*
scheme answers both: any k of the n shares recover the secret, so up to
n minus k shares can be lost, and up to k minus 1 can be stolen or misused
without effect.

## Shamir's scheme

In 1979 Adi Shamir, and independently George Blakley, published threshold
schemes. Shamir's rests on one fact from school algebra: two points fix a
straight line, three points fix a parabola, and in general k points fix a
polynomial of degree k minus 1. Fewer points leave it entirely open.

{{#diagram secret-sharing}}

To split a secret s into n shares with threshold k:

1. Choose a polynomial of degree k minus 1 whose constant term is the
   secret and whose other k minus 1 coefficients are random:
   `f(x) = s + a1*x + a2*x^2 + ... + a(k-1)*x^(k-1)`.
2. Give each holder a point of it, `(1, f(1))` to the first, `(2, f(2))`
   to the second, and so on up to `(n, f(n))`.
3. Throw away the polynomial.

To recover the secret, any k holders put their points together and compute
the one polynomial of degree k minus 1 through them, by *Lagrange
interpolation*. Its value at x = 0 is the secret.

All arithmetic is done in a *finite field*: modulo a prime, or in the field
of 256 elements for one byte at a time. That is what makes the scheme
perfect: in a finite field, k minus 1 points are consistent with every
possible secret, each with the same probability. A holder with fewer than k
shares learns nothing, not even a hint, however much computing power they
have. No other tool of cryptography described in this manual is secure in that
unconditional sense.

### A worked example

Take the secret 1234, three shares needed of six, and arithmetic modulo the
prime 1613. Choose two random coefficients, 166 and 94:

```text
f(x) = 1234 + 166 x + 94 x^2   (mod 1613)

share 1: (1, 1494)     share 4: (4, 176)
share 2: (2, 329)      share 5: (5, 1188)
share 3: (3, 965)      share 6: (6, 775)
```

Any three of these points, say shares 2, 4 and 5, fix the parabola and
give f(0) = 1234. Shares 2 and 4 alone fit a parabola through every value
of f(0) from 0 to 1612, one each, so they say nothing about the secret.

A real key of 256 bits is shared in the same way, either with a prime of
more than 256 bits or byte by byte in the field of 256 elements. Each share
is then as long as the secret.

## Properties worth knowing

- **Shares can be added.** New shares for new holders can be made from the
  polynomial while it is known, without changing the secret or the other
  shares.
- **Shares can be renewed.** The holders can together move to a new random
  polynomial with the same secret, so that shares stolen before the change
  are worthless after it. This is *proactive* secret sharing.
- **Holders can be weighted.** A holder who counts double simply gets two
  shares.

## Beyond reconstruction

Shamir's scheme has one moment of weakness: to use the secret, k shares
are brought together and the whole secret exists, in one place, at that
moment. Whoever controls that place has it.

Two developments address this.

- **Verifiable secret sharing** (Paul Feldman, 1987) lets every holder check
  that their share is consistent with the others, so that a dishonest
  dealer cannot hand out shares that recover nothing, or a wrong secret.
- **Threshold cryptography** never recovers the key. Each holder uses their
  share to compute a *partial* signature or decryption, and k partial
  results combine into a whole one. FROST, RFC 9591, does this for Schnorr
  signatures such as Ed25519: the group's signature is an ordinary
  signature, and the group's private key never exists anywhere.

## Caveats

- **The dealer sees the secret.** Whoever splits it held it whole, and the
  shares are only as safe as the dealer's machine was at that moment. A
  key can instead be generated already shared, by a distributed key
  generation among the holders.
- **Reconstruction is a single point.** The secret is whole where it is
  recovered, as the previous section says.
- **Shares must be authentic.** Plain Shamir checks nothing: a changed
  share silently gives a wrong secret. Shares are signed, or the secret
  carries a check value, or the scheme is verifiable.
- **k colluding holders have it all.** The threshold is a statement of how
  many holders may be trusted not to act together.
- **Sharing decides who may, not when.** When holders should release their
  shares is a matter of policy, and the scheme enforces none; real systems
  tie the release to a condition each holder checks for itself.

## Where atomos uses it

- A site's restore key is not split: no site holds another's in parts,
  and nothing releases parts. The project's backup key opens the restore
  material of a site an administrator declared lost, which
  [Backups](../../concepts/backups.md) explains. This is planned.
- The recovery key, which opens a project's vault when no administrator is
  left, is deliberately never split: it is one key, written once on paper by
  hand and kept offline. What it signs, such as an administrator admitted,
  is recorded; a read of the vault or of a device with it is seen by
  nobody, so the paper's custody is the one wall, as
  [Manage administrators and the recovery key](../../guides/users/manage-administrators.md)
  describes.
  <!-- Said as the product does it today (attack-r61-1); where the answer
  to attack-r61 D1 changes what the paper reaches, the block that builds
  it rewrites this. -->

## Specifications

- [Shamir 1979](https://dl.acm.org/doi/10.1145/359168.359176), *How to
  Share a Secret*, Communications of the ACM
- [Blakley 1979](https://doi.org/10.1109/MARK.1979.8817296), *Safeguarding
  Cryptographic Keys*, AFIPS
- [Feldman 1987](https://doi.org/10.1109/SFCS.1987.4), *A Practical Scheme
  for Non-interactive Verifiable Secret Sharing*, FOCS
- [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591), *FROST*, threshold
  Schnorr signatures in two rounds

## Related

- [What cryptography gives](what-cryptography-gives.md)
- [Digital signatures](signatures.md), which threshold schemes compute in
  parts
- [Quorum, consensus and split brain](../availability/quorum-and-consensus.md),
  the majority that decides when shares are released
