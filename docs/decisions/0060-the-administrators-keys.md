# 0060 -- The administrators' keys, their signatures and the vault encrypted to them

**Date:** 2026-12-12 · **Status:** accepted 2026-12-12, the builder's
(M18.24, M18.25), as [0057](0057-the-administrators-trust-model.md) left
the formats to the builder · **Builds on:**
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
- TPM and FIDO2 holding the key, reads through a Management Server logged,
  `atomos admin renew` (M18.29) and devices' chain of trust (M18.27) are
  not built.
