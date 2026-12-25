# 0024 — A verifier of our own for the archive's signature

**Date:** 2026-10-07 · **Status:** superseded in part; accepted (Q-083); since
2026-10-19 the signatures are checked by OpenSSL rather than `ring`, the
OpenPGP framing still ours ([0040](0040-openssl-everywhere.md)) ·
**Paragraphs:** §4, §7, §10, §13 · **Superseded in part by:**
[0040](0040-openssl-everywhere.md)

## Context

A build may take the word of Debian's archive — which packages it holds, and
so whether a package step kept yesterday is still current (Q-079) — only once a
key the base image already trusts is shown to have said it (§13). The archive
says it in `InRelease`, a clear-signed OpenPGP message. Q-082 released rPGP for
checking it, and rPGP did not pass the pipeline: eighteen duplicate crates, a
second generation of RustCrypto in the binary against §4, and an advisory
exception without an end date against §10.

## Decision

**A narrow verifier of our own, on `ring`**
([`atomos_engine::openpgp`](../../crates/atomos-engine/src/openpgp/mod.rs)).
`ring` is already in the build. What is ours is the OpenPGP framing: the
armour, version-4 key and signature packets, the hashed subpackets, and the
canonical form of a clear-signed text. **No cryptography of our own, no new
crate, no exception in `deny.toml`.**

It reads what Debian signs and refuses everything else:

- **Version 4** keys and signatures, the only ones the archive's keyring holds.
- **RSA from 2048 to 8192 bits and Ed25519** — the archive's subkeys are RSA
  4096, its release keys Ed25519 — through `ring`; any other algorithm is a key
  that signs nothing. (Since 2026-12-13 RSA from 3072 bits; see *Later*.)
- **SHA-256, -384, -512.** A signature over SHA-1 or MD5 counts for nothing.
  (Since 2026-12-13 a revocation counts over SHA-1 too; see *Later*.)
  One over a digest OpenPGP does not name at all refuses the file, as `sqv`
  refuses it: no signer made it, so somebody changed it.
- **A signing subkey counts only when its primary binds it, it signs the
  binding back, and neither is revoked or expired** — the newest binding
  decides. Without the cross-signature anybody could claim somebody else's
  subkey.
- **A primary key signs only when its newest self-signature says so**, or
  says nothing about it, as it always could.
- **A signature with a critical field this does not understand is no good**
  (RFC 9580, 5.2.3.7). A revocation by a third key, which the keyring does not
  hold, is not read — as `gpgv` reads it.
- **Good when at least one signature is**, by a key the keyring trusts to sign
  at that moment; one by a key it does not trust, or no longer trusts, counts
  for nothing — which is how one archive key hands over to the next. **A
  signature that names a trusted key and does not verify refuses the file**:
  that is what a forgery looks like.
- **The signed text comes back, and only it**: nothing may stand before the
  message or after its signature, a line starting with a dash has to be
  escaped, and the spaces and tabs at line ends that no signature covers are
  not in what comes back.
- **Clocks may differ by thirty minutes**, as Sequoia allows.
- **The armour's checksum is read and not held against the bytes**: RFC 9580
  (6.1) says a mismatch must not refuse a message, because the signature is
  what says the bytes are the bytes.

## What checks it

- **Debian's own files**: the three `InRelease` of trixie, its updates and its
  security suite verify with exactly the signers `gpgv` names, against
  `debian-archive-keyring`; a changed byte in what was signed is a forgery; the
  keys end when the keyring says.
- **A key made for the cases Debian's files never are**, by a script beside
  the tests: a revoked subkey, one without its cross-signature, a primary
  whose newest self-signature stopped it signing, a signature over SHA-1, one
  that has ended, a subkey that has ended. Switching off the cross-signature
  check, or the revocation check, fails its test.
- **`sqv` and `gpgv` as oracles** (§7), on Debian's files with random edits:
  the verdict here is never more lenient than `sqv`'s — the verifier apt
  itself runs — nor than `gpgv`'s where the two agree, and the text it returns
  is the text `sqv` authenticates. It is stricter in two ways only, both
  measured: armour that only nearly says where the signature starts, which
  both tools read, and a bad signature by a trusted key beside a good one,
  which `gpgv` refuses as well and `sqv` lets the good one carry. Twenty
  thousand edits, run once; four hundred in every merge run.
- **Fuzzing**: `verify_signed` checks any message against Debian's keyring,
  `read_keyring` reads any key file and checks a message against it.

## Alternatives

**rPGP with two exceptions** — the established implementation, and a second
copy of the cryptography with exceptions that last until it moves to
`digest` 0.11. **Waiting** — and no archive state until then.

## Consequences

A few hundred lines of security-relevant parsing are ours, and held to more
than the usual for it. The archive check of Q-079 can take its last step: an
answer that has been checked.

## Later

**2026-10-30.** The verifier reads **detached signatures** too -- a signature
over a file's bytes beside it, as Rust's release manifests carry one (Q-212)
-- by the same rule as a clear-signed message, the one judging both: a
trusted signer, a digest that counts, a time it holds, a forgery refusing the
file. Its own oracle holds it to `sqv` and `gpgv` on Debian's `Release` and
`Release.gpg`, and `verify_detached` fuzzes it. And a key atomos pins by its
fingerprint may be **anchored** by it (Q-283): its primary signs on that
alone, whatever its own signatures say -- for Rust's key, whose only ones are
SHA-1. Debian's keyring is read as before.

**2026-12-13.** Held to the cryptography standard of 2026-12-13 (the owner's
O1: nothing weak or outdated anywhere atomos builds):
- **RSA from 3072 to 8192 bits.** The floor rises from 2048 to the 128 bits
  of security BSI TR-02102-1 asks of RSA -- every key atomos verifies with is
  RSA 4096 or Ed25519 -- and the ceiling this record always named is now the
  code's too: a larger key buys nothing anybody signs with and costs the
  verifier time. A key outside it signs nothing.
- **A key is pinned by the SHA-256 of its key packet**, framed as a
  version-4 fingerprint frames it (0x99, two bytes of length, the body) --
  `Keyring::pinned` and `Pinned::key_sha256`. The fingerprint, SHA-1, stays
  the key's *name*, the one it is published and said by, and pins nothing.
- **An anchored key's revocation of itself is honoured.** The anchor
  believes none of the key's own signatures *for* it; a revocation the key
  made of itself still ends it, as it ends any key.
- **A revocation counts over SHA-1 and SHA-224 as well**, of a key or of a
  subkey, where no other signature does. Honouring a revocation can only
  refuse: one a collision forged ends a key, and admits nothing. And a key
  pinned because its own signatures are SHA-1 -- Rust's -- revokes itself
  over SHA-1 as well: a rule that ignored that revocation would ignore it
  exactly where pinning exists. MD5 and RIPEMD-160 stay out: RFC 9580
  forbids making a signature with either.

**2026-12-23.** One verifier of a **release**, on this reader (roadmap M24.2;
debianexit's addendum, item 4): `atomos_engine::release::verify(source, …)` holds a
release of the base line to its pin -- its SHA-256 and size -- and to its
project's word, in the one way its recipe names:
- a **detached signature** over the file, or over the file decompressed
  where the project signs the uncompressed tar (util-linux, kernel.org);
- a **clear-signed list of checksums** naming the file's SHA-256
  (`release::listed`, which needs no release and is asked before one
  is fetched);
- a **signed tag**: the tag object pinned by its SHA-256, naming the pinned
  commit and the recipe's tag, its signature verified over its payload as a
  detached one. That the release archive is the tag's tree is proven once,
  when the source is pinned, and repeated by every bump of the pin.

The detached path now hashes the signed data part by part and bounds only
the signature, which it parses: a release is as large as it is, and hashing
it costs its length. No SHA-1 check is added for a tag's object name; the tag
object is pinned by SHA-256. Its consumers, each through that one function
and none with a reader of its own: the build facility's pinned sources
(`facility::signed_for` is `listed`), the watch of new releases (onewatch,
M24.9) and the security supplier's intake of fixed releases
(securitysupplier), and the bump of a pin (M24.12). One check of a release
stays outside it: the manual's build checks the Wayland protocols' tarball
it reads (`atomos-manual-build`, `wayland.rs`) with this reader's
`verify_detached` directly, under keys it pins by the same SHA-256 -- until
that tarball is a recipe's source.

A pinned key's file holds the pinned certificates alone, and is refused
otherwise (`Keyring::pinned`, the one way to read a key atomos pins). An
anchor added trust to one key of a keyring and restricted none: a key file
holding the pinned certificate and a second let the second sign by its own
self-signatures, though the recipe named only the first. Now another
certificate beside the pinned ones -- of a kind the reader leaves out as
well, never dropped unseen -- refuses the file, the refusal naming the pins
it holds, and a key read into a pinned keyring later signs nothing. Every
reader of a carried key goes through it: a release (`release::keyring`),
Rust's manifest (`programs::toolchain`), the Wayland tarball's keys
(`atomos-manual-build`); Debian's keyring, many keys by design and none
pinned, is read as before.

**2026-12-24.** A **signing subkey of a pinned primary** signs, where it
would under the primary unpinned (the coordinator's ruling of 2026-12-24).
The pin of 2026-12-23 let the pinned primary alone sign -- its subkeys,
which no pin names, signed nothing -- and so refused the releases of
OpenSSL, expat and pcre2, whose primaries only certify and which sign with
a subkey (OpenSSL 3.5.10 by C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2, found by the corelibs block on the
real releases). A pin names a primary by its whole key packet; what that
key itself bound, validly, is that key's word, as RFC 9580 has it. So a
subkey of a pinned primary signs when all of this holds:
- its newest binding (0x18) is made by the pinned primary over a digest
  that counts -- SHA-1 and MD5 never -- and holds;
- that binding says it signs, and carries the subkey's back-signature
  (0x19), made by the subkey over a digest that counts;
- neither the primary nor the subkey is revoked or expired, at the times
  the rule for unpinned keys judges them: the primary's own newest
  self-signature holding over a digest that counts, as it would unpinned;
- its algorithm and size pass the rule any signer's do.

Everything else in a pinned file still signs nothing -- a subkey of another
primary set beneath it, one that encrypts, one bound over SHA-1. Rust's key
gains nothing: its own signatures are SHA-1, so its primary is not judged
to hold, and it signs alone on its pin as before. The tests hold each case
to the unpinned rule and to `gpgv` and `sqv` -- which accept a binding over
SHA-1 where this standard does not -- and the three projects' real keys to
their real signatures (`tests/openpgp.rs`); `read_keyring`'s fuzz target
holds that a pin adds its primary and nothing the file read unpinned would
not trust.

**2026-12-25.** **A release's key is judged at the moment it signed** (the
coordinator's ruling of 2026-12-24 on the corelibs block's report, item 10:
"an expired key's older release stays checkable by its pin"). A release is
a file pinned by its hash and signed once; expat's key ends on 2026-12-28,
and judged at the moment of the check it would refuse expat 2.11.0, which
it signed while it lasted. So the keyring `release` verifies with judges a
key's expiry, and the self-signatures and bindings that give it, at the
moment each signature says it was made (`Keyring::when_signed`), as `gpgv`
counts a signature by a key expired since; a revocation still ends a key
at the moment of the check, however late it came, since honouring one can
only refuse. The archive's `InRelease`, an update and every other check
keep judging both at the check's moment: what they say must be current,
and so does a release's admission, before its hash is pinned
(`release::admit`): a signature's moment is its signer's own word, and
judged at it a key that has ended would vouch for whatever is dated back
into its life. A pinned primary stays the exception Q-283 makes of it, at
admission as everywhere: it signs on its pin alone, whatever its own
self-signatures say, so its end is named, not enforced; whether admission
should hold it to that end is a question of its own (the coordinator's
ruling of 2026-12-25 on corelibs2's review). A pinned release is verified by `release::verify`
(REQ-SIGN-192), a release being pinned admitted by `release::admit`
(REQ-SIGN-194); a signature's own expiry stays judged at the check's
moment in both. A verified release says when each signer's key stops
signing -- a subkey when its binding or its primary's self-signature ends
it, a pinned primary when its own self-signature says -- and
`release::Verified::ending` names that moment from sixty days before it
(`release::NOTICE`, the ruling's sixty days), for the watch (M24.9) to
name, so that the project's renewed certificate is carried, whole, before
its next release is refused (REQ-SIGN-193).
