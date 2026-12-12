# 0060 -- The administrators' keys, their signatures and the vault encrypted to them

**Date:** 2026-12-12 · **Status:** accepted 2026-12-12, the builder's
(M18.24, M18.25; the renewal M18.29, recorded at Q-389), as
[0057](0057-the-administrators-trust-model.md) left the formats to the
builder · **Builds on:**
[0057](0057-the-administrators-trust-model.md),
[0040](0040-openssl-everywhere.md), [0019](0019-the-vault-sealed-whole.md)
· **Paragraphs:** §11d, §12

## Context

Decision 0057 asks one personal key per administrator, made by atomos,
under a passphrase, that OpenSSH and Git use as they are and that opens the
project's vault; the vault encrypted to every administrator's key, no
passphrase shared; the cryptography OpenSSL's alone (0040), nothing written
by hand but the formats around it. Three formats had to be chosen -- the
key's file, a signature, and the vault -- and how a project's vault of
before, sealed under a passphrase, becomes one.

## Decision

**The key is Ed25519, kept in OpenSSL's encrypted PKCS#8 container.**
OpenSSH's own private-key format derives its key with bcrypt-pbkdf, which
OpenSSL does not have; the encrypted PKCS#8 container (RFC 5958, PBES2 of
RFC 8018) is one OpenSSL reads, and `ssh-keygen` -- and so Git's SSH
signing -- reads it as it is, which an oracle test holds. Its key is
derived by scrypt (RFC 7914), `N` 2^14 and `r` 8 -- sixteen mebibytes, the
most OpenSSL's reader of PKCS#8 lets a file ask for -- and `p` 64, about a
second and a half on the machine this was measured on, what opening the
vault cost before; the key is encrypted with AES-256-CBC. The PBES2
structure is written as DER by atomos (OpenSSL's own writer of it cannot
be given scrypt's parameters from Rust), and read back by OpenSSL; an
unencrypted key is refused. The file is `~/.ssh/id_atomos`, beside
OpenSSH's own keys, or wherever `ATOMOS_ADMIN_KEY` says, mode 0600, its
public half beside it as `id_atomos.pub`. Its passphrase is held to what
the vault's was: twelve characters at least, not one or two repeated.

**Signatures are OpenSSH's own** (`PROTOCOL.sshsig`), SHA-512 inside, as
`ssh-keygen -Y sign` makes and checks them: an admission in the namespace
`atomos-administrator`, over the entry's statement --
`atomos administrator`, then its name, key, `created` and `expires`, a line
each -- and a commit in Git's namespace, `git`. A commit is verified as
Git does: the `gpgsig` header and its continued lines taken out of the
object are what was signed; the signer must be an administrator the
project admitted whose key signed on the committer's day.

**The vault has one key, wrapped to each administrator's key** as age
wraps a file key to an `ssh-ed25519` recipient: the Ed25519 public key
mapped to its X25519 point (RFC 7748's birational map, computed with
OpenSSL's big numbers on the public value), an ephemeral X25519 agreement,
HKDF-SHA-256 salted with both points and labelled `atomos vault recipient
ssh-ed25519`, ChaCha20-Poly1305 over the key. The private side uses
OpenSSL's X25519 key of the Ed25519 seed. A recipient's line carries the
key's fingerprint as `ssh-keygen -l` prints it. The entries and the whole
file are sealed with the vault's key as before (AES-256-GCM-SIV, 0019);
an entry atomos made is marked `generated`. The first line,
`atomos project vault`, tells it from a machine's vault, which stays a
vault under its machine's passphrase.

**Admission is a chain to the first administrator.** The project's first
administrator admits themselves; every other admission is signed by an
administrator, on a day their key signed, and leads back to the first. An
entry without an admission is a person asking. Removing an administrator
re-signs, with the remover's key, every admission the removed one made;
removing the first makes the remover the first. M18.27 extends this to the
recovery key and to devices.

**A key is renewed by the key before** (Q-389, M18.29). The entry takes
the new key and its days; `renewed` keeps each key before, oldest first,
with its `created` and `expires` and that key's signature over the entry
that followed it -- the same statement an admission is over, in a namespace
of its own, `atomos-administrator-renewal`, so that no admission and no
commit's signature is a renewal, nor one of these either of them. The
admission stays over the entry as it was admitted, the first of `renewed`,
and the chain is checked link by link: each renewal the key before's, over
the next entry, made on a day it renewed on -- from its `created` to the day
before its `expires`, or the `GRACE` of thirty days after, a month's absence
and no longer, which a stolen key could use too -- to a key no entry holds
or held. An administrator who admits another again -- renewing their own
key, or standing in for one removed -- signs that entry as it is now, and
its `renewed` goes. The vault is encrypted anew to the new key in place of
the old, under a new key of its own. The person's key is one for every
project, so the key before is kept beside the new one as `id_atomos.previous`
until the next renewal, and signs the renewal in each other project.
Every key is good for a year at most, made on no day to come, renewed no
earlier than the key before and to one successor: a key is in the list once.
A renewal's day remains the renewer's word where no Management Server's
push hook judges it by its own clock (M9.21) -- the residual risk the
administrators' page names, with its bounds.

**A key past its day signs nothing new**: `Commit::signer` and the
admitter's own check refuse it, and every command that reads the project
says a key within thirty days of its day and refuses one past its `GRACE`,
which nobody can renew any more and to which the vault is still encrypted.

**A vault sealed under a passphrase is moved by an explicit step**: by the
first administrator's `atomos admin init`, to their own key alone, or by
`atomos vault move`, to every administrator the project admits -- each
named with their fingerprint and vouched for first, on the terminal or by
`--fingerprint` for each, as the project's file is unauthenticated and its
first entry the unvouched root of the admissions; no other command opens it
before. Its passphrase is asked once;
every entry goes into a vault encrypted to them;
that vault is opened again with the administrator's key and every entry
held to the old one's; only then is it written in the old one's place, in
one rename. A vault of before 2026-10-28 (Q-236) is read with its cipher on
the way. `atomos vault passphrase` is gone.

**The vault, not the file, says whom it is encrypted to** once it is.
Adding and removing an administrator compare the file's list with the
vault's recipients and refuse a difference; removal re-encrypts to the
vault's recipients less the one leaving. Admitting a person who asked shows
the fingerprint of the key the file lists for them, vouched for as above
before it is signed.

## Alternatives

- **OpenSSH's own private-key format.** Needs bcrypt-pbkdf, which OpenSSL
  lacks; writing it would be key derivation by hand (§11d).
- **age's `scrypt` or a passphrase per administrator in the vault.** The
  person would have two secrets, and nothing would sign.
- **An X25519 key beside the Ed25519 one.** Two keys to keep, renew and
  revoke per person, against 0057's one key for everything.
- **A renewal that replaces the admission, the chain left to the
  repository's history.** A shorter file, but the file alone would no longer
  say whether a key is the person's: a key and a "renewal" made up by anyone
  who writes to the repository would read. Kept in the file, a forged
  renewal is refused where the project is read; re-signing by the admitter
  keeps the chain short.
- **A renewal admitted by another administrator.** The person renewing is
  the one who knows the key is theirs; asking a colleague each year would
  make the reminder everybody's chore, and a person alone in a project
  could not renew at all.
- **Moving on first opening, to the list the file says.** No step to
  remember, but the recipients would be taken unseen from a file anyone
  with write access can change: whoever holds the old passphrase would
  encrypt every secret to a list an attacker wrote.

## Consequences

- A person's `id_atomos` signs Git commits with `gpg.format ssh` and
  `ssh-keygen -Y`, and `atomos admin init --sign-commits` sets that up.
- Opening the vault costs one scrypt of the key per command, as Argon2id
  cost before.
- A removed administrator keeps what they could read: `admin remove` lists
  every entry with how it is made anew; atomos changing its own by itself is
  left to M18.23.
- A first administrator's `renewed` grows by one key a year, as nobody
  admits them again; every other's is as long as the renewals since their
  admitter last acted.
- A renewal's day is the day its entry says, as for any signature without a
  time of its own: an old key that leaks can be chained forward a year a
  link, within the bounds above, until a Management Server's push hook
  judges renewals by its own clock and devices take only what it let in
  (M9.21, M18.27); a key believed stolen is removed and its holder admitted
  again, never renewed.
- TPM and FIDO2 holding the key, reads through a Management Server logged
  and devices' chain of trust (M18.27) are not built.
