# 0060 -- The administrators' keys, their signatures and the vault encrypted to them

**Date:** 2026-12-12 · **Status:** superseded in part; accepted 2026-12-12, the builder's
(M18.24, M18.25; the renewal M18.29, recorded at Q-389; the recovery key
M18.28, recorded at Q-384), as
[0057](0057-the-administrators-trust-model.md) left the formats to the
builder; the recovery key's encoding amended 2026-12-24 (the recovery
engine, roadmap M4.166); the blank sheet's command line amended
2026-12-26 by [0285](0285-the-command-line-standard.md) (roadmap M3.43);
the project vault's generations amended 2026-12-30 (roadmap M5.37);
the words' language named in English alone 2026-12-31 by
[0413](0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)
(roadmap M3.396); the emergency sheet's print signed, amended 2026-12-31
(roadmap M18.28); a departure from the vault built 2026-12-31
(roadmap M18.23) ·
**Builds on:**
[0057](0057-the-administrators-trust-model.md),
[0040](0040-openssl-everywhere.md), [0019](0019-the-vault-sealed-whole.md)
· **Paragraphs:** §11d, §12 · **Amended by:**
[0270](0270-one-password-policy-enforced-through-the-login-daemon.md),
[0285](0285-the-command-line-standard.md),
[0316](0316-a-person-s-credentials.md);
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(the administrator list's acts signed in the register's namespaces);
[0418](0418-every-act-on-its-actor-s-permission-alone.md) (a recovery key's use confirmed by one
holder of `full`, no independence asked);
[0349](0349-the-project-ledger.md) (2026-12-27: which fact lives in the
register and which in the project ledger);
[0452](0452-the-administrator-s-seed-file.md) (the seed file beside the key);
[0413](0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)
(2026-12-31: the words' language named in English alone) ·
**Superseded in part by:** [0074](0074-the-cryptography-crate.md)
(2026-12-13, the owner's cryptography standard, Q-410: the administrator's
and the recovery key's signatures RFC 10073's composite of ML-DSA-87 and
ECDSA P-384, the vault's recipients HPKE with MLKEM1024-P384, one seed
file for an administrator's keys; roadmap M4.16, M4.18, M4.19)

> **Amended 2026-12-24** (recordsconform): what this record chose for the
> key's algorithm, for the signatures and for the vault's recipients is
> replaced. The signature half of
> [decision 0066](0066-post-quantum-key-exchange.md#signatures-superseded),
> which named Ed25519 the one signature, was superseded on 2026-12-13 by the
> owner's cryptography standard, recorded with
> [decision 0074](0074-the-cryptography-crate.md) and confirmed as Q-410:
> every signature atomos makes, an administrator's included, is RFC
> 10073's `COMPSIG-MLDSA87-ECDSA-P384-SHA512` (roadmap M4.16, its first
> slice built in `atomos_cryptography::signature` on 2026-12-23); the
> vault's key is wrapped to each recipient by HPKE with MLKEM1024-P384, in
> place of the X25519 agreement mapped from Ed25519 (M4.18); and an
> administrator's key file becomes one seed under one passphrase yielding
> the signing pair, the HPKE pair and the SSH key, scrypt, CBC and PKCS#8
> removed (M4.19). Ed25519 stays only where a protocol fixes it, SSH's
> keys among them. M4.18 and M4.19 are not begun: until they are built,
> the code is still what the text below describes.

> **Amended 2026-12-24** by [decision 0316](0316-a-person-s-credentials.md),
> point 7 (accepted; the format is the study personalsecrets' design,
> following the owner's order D-20261224-0138 of 01:38: one central
> recovery engine for every recovery code, never logic of its own;
> carried by the block recoverycode, roadmap M4.166): the recovery key's seed is
> written, shown, read and printed by `atomos-recovery` in its words, not
> in Bech32m: a header naming the kind, the version and the language, 24
> words of 11 bits from BIP-39's English or dys2p's German list, and 3
> Reed-Solomon check words over GF(2048) bound to the header, the kind and
> the scope bound into the check and the derivation. The three reasons
> below against BIP-39's words are answered by that format: both lists
> carry licences on the allow list (MIT, BSD-3-Clause); three check words
> detect any three wrong words for certain, or correct one and detect
> two, where BIP-39's eight bits let one wrong word in 256 through; and
> the reader completes a word after its first four letters. Until
> recoverycode lands, the Bech32m form below is what is built.

> **Amended 2026-12-27** by [decision 0349](0349-the-project-ledger.md) as
> amended against
> [0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
> (block ledgeronregister): **where which fact lives.** Whether a key is an
> administrator's -- its grant, renewal, scope, suspension and removal, the
> day it expires on -- and which key is the recovery key are acts of the
> admission register alone, each signed as above in its namespace
> `atomos-register-<kind>`. Everything else the administrators decide about
> the project -- a version proposed and published, a write of the vault,
> an incident, the lock list raised, an erasure -- is an entry of the
> project ledger, signed by its actor alone (D-20261227-1912) in the
> namespace `atomos-project/<kind>`, which names the register's head its
> actor was judged against and keeps no list of administrators of its
> own: a key signs an entry where the register lists it at that head, on
> a day before it expires.

> **Amended 2026-12-26** by [decision 0285](0285-the-command-line-standard.md)
> (the `key` noun, roadmap M3.43): the blank sheet is no act of its own.
> `--blank-sheet-output <file>` of each command that shows a recovery key's
> words -- `atomos init`, `atomos key create recovery`, `atomos key rotate
> recovery` and `atomos admin remove --rotate-recovery` -- writes it to a
> file that must not be there, before the words are shown, so that they go
> onto it; `atomos admin recovery-key --blank-sheet <file>` below is gone
> with `admin recovery-key`.
> And a use of the recovery key is *confirmed*, as roadmap M3.113 has the
> owner's word of 2026-12-20: `atomos admin confirm` writes
> `recovery.used.confirmed`, signed under the namespace
> `atomos-recovery-confirmation` below, and `acknowledge` is only the
> configuration's.

> **Amended 2026-12-27** by [decision
> 0418](0418-every-act-on-its-actor-s-permission-alone.md) (the owner,
> voice, about 19:12, D-20261227-1912): **a use of the recovery key is
> confirmed by one administrator who holds `full`**, the one the use
> admitted too, in the namespace `atomos-recovery-confirmation`, which
> stays. The namespace table's "an administrator admitted independently of
> the use: whose admission leads back neither through the one it admitted
> nor through another use nobody independent confirmed" is withdrawn: no
> independence is asked, and every other administrator is told of the
> use, confirmed or not, with who confirmed it and why.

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
project admitted whose key signed on the committer's day. (*Superseded
2026-12-30:* administrators sign no Git commit; see the amendment at the
end.)

> **Amended 2026-12-25** ([decision 0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md),
> the coordinator's ruling D-20261225-1325): in a project with a plane,
> the administrator list's grants, scopes, suspensions and removals are
> acts of the admission register, each signed as above in a namespace of
> its kind, `atomos-register-<kind>`, and machines read the list from the
> register, not from the image. Without a plane a project has exactly one
> administrator (D-20261225-0852), and machines read the image's list.
> *Changed 2026-12-28* (adminidentity; D-20261227-1526-31,
> D-20261228-0305-4): without a plane a project has as many administrators
> as its owners admit, each in force once signed; machines read the
> image's list all the same.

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
vault under its machine's passphrase. **Amended 2026-12-24** (Q-489, roadmap
M4.58): after the entries, the vault's compartments, a line each --
`compartment <name> <sealed>`, the body of what atomos keeps of its own
sealed whole with the vault's key and bound to its name: a machine's vault
and its passphrase in `machines/<machine>`
([projects](../planning/projects.md#the-compartments)).

> **Amended 2026-12-30** (vaultsecrets; roadmap M5.37): an entry's value is
> a generation of it, atomos's one generation model
> (`atomos_vault::generation`). The first is written under the entry's
> name alone, every later one under `<name>#<generation>`, each sealed
> bound to its own line's name; a line atomos made says `generated` and,
> where the generation is not active or its age is known, its state and
> since when -- `staged@<seconds>`, `active@<seconds>`,
> `superseded@<seconds>`, seconds since the Unix epoch. An entry holds one
> generation, or two while a rotation overlaps them; a retired generation
> has no line, and its number is never given again while the entry is
> kept -- nor is the entry deleted, renamed or set by hand, so that no
> number comes back. A person's entry has
> one generation and no state: a value set by hand replaces it, and one
> atomos made for a workload only atomos rotates, when an operator asks.
> An instant is information, never evidence: a rotation's next phase waits
> until every member of the cluster runs an image built with the one
> before, as the record of the build of the version each was published
> last says it (`vault_entries`, [the build's record](../build/manifest.md))
> -- a version is the moment of its inputs, not of its build (Q-325), and
> no clock tells what an image holds.

> **Amended 2026-12-31** (emergencysheet; roadmap M18.28,
> D-20261229-2152-17): a fifth statement, `atomos-recovery-sheet`, is
> signed by the administrator who holds `full` and prints the recovery
> key's emergency sheet: `atomos recovery sheet`, the key's fingerprint,
> the day, and what the sheet says of the project -- its name, its domain
> and its root's fingerprint, a field it lacks empty. The project's file
> keeps each print under `recovery.printed`; `validate`, `build` and
> `test` say `emergency-sheet-outdated` where the last print of the
> current key is not signed by such an administrator or says otherwise
> than the project now does. The blank sheet of `--blank-sheet-output` is
> that emergency sheet, a file of PDF with the cold-start card after it.

**Admission is a chain to the first administrator.** The project's first
administrator admits themselves; every other admission is signed by an
administrator, on a day their key signed, and leads back to the first. An
entry without an admission is a person asking. Removing an administrator
re-signs, with the remover's key, every admission the removed one made;
removing the first makes the remover the first. The recovery key is a root
beside the first (below): an entry `admitted` `by: recovery` is its
admission, and stands only with its use recorded. M18.27 extends this to
devices.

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

**The recovery key is an Ed25519 key too, printed in Bech32m** (Q-384,
M18.28). Of the same kind as an administrator's, it signs as one does --
an admission in `atomos-administrator`, its own record of each use in
`atomos-recovery-use` -- and the vault is wrapped to it as to one; the
administrator who makes it vouches for it in `atomos-recovery-key`, over
`atomos recovery key`, its key and `created`. Its private half is never a
file under a passphrase but its 32-byte seed, printed for paper in Bech32m
(BIP-350): the human-readable part `atomos-recovery`, `1`, the seed's 52
five-bit values and six of checksum, in upper case, then the 58 in groups
of four, five groups to a line, which the reader takes back with any white
space, in one case or the other. The checksum is a BCH code: every error of
up to four characters is found for certain, and any other but with a chance
of about one in a billion; Bech32m's constant closes Bech32's weakness
against a `q` added or taken away before a final `p`; the alphabet leaves
out `1`, `b`, `i` and `o`, which a hand and an eye take for others. The code
is written here, as a format around cryptography may be (§4), to BIP-173 and
BIP-350, held to the vectors of BIP-350 and fuzzed (`read_recovery_key`): no
crate for it is in the workspace's sources, and the one the Bitcoin
projects keep would be a dependency for sixty lines. The project's file
keeps its public half under `recovery`, the uses under `recovery.used`, and
each key it replaced under `recovery.rotated`.

**Nothing of the recovery key is taken on the file's word.** Five statements
are signed, each in a namespace of its own, one field a line (the fifth
amended 2026-12-31, roadmap M18.28):

| Namespace | Signed by | Over |
| --- | --- | --- |
| `atomos-recovery-key` | the administrator who vouches for the key | `atomos recovery key`, the key, its `created` |
| `atomos-recovery-use` | the recovery key | `atomos recovery use`, the day, whom it admitted, their key's fingerprint, and the digest of the admission's signature |
| `atomos-recovery-rotation` | the administrator who replaces it | `atomos recovery rotation`, the key replaced and its day, the key after and its day, how many uses stood, and the digest of those uses -- each record and its signature, in order |
| `atomos-recovery-confirmation` | an administrator admitted independently of the use: whose admission leads back neither through the one it admitted nor through another use nobody independent confirmed | `atomos recovery confirmation`, the use's fields, and the reason |
| `atomos-recovery-sheet` | the administrator who holds `full` and prints the emergency sheet | `atomos recovery sheet`, the key's fingerprint, the day, and the project's name, domain and root's fingerprint as the sheet says them |

A digest is written as a fingerprint is, `SHA256:` and base64 without its
padding, of the armoured signature, or of the uses one after another. The
replacements link the first key to the current one, each by an
administrator's signature, so that a key written under `rotated` by hand
admits nobody; and what a replaced key signs is taken only where it is one
of the uses its replacement covers, or the admission such a use names -- a
day is its signer's word, a digest is not. Every signature an administrator
made here is made again by whoever removes them, and by their key renewed,
as `made` is -- but a confirmation, a person's word that a use was
right, is withdrawn with them, and a print of the emergency sheet by one
removed is not signed again: they handled the paper, so the sheet is said
to be printed anew (`emergency-sheet-outdated`). An administrator whose key
is renewed still holds the project, so each print they made is signed
again by their key renewed, as the rest of what they signed is, and the
sheet stays taken -- but only a print their old key signed as it stands:
one edited or written by hand in their name is left as it is, still not
taken, so that the new key never certifies what no paper says. The
administrator who vouched for the current
key is removed only with the key replaced (`--rotate-recovery`): they may
hold its paper.

**A key past its day signs nothing new**: `Commit::signer` and the
admitter's own check refuse it, and every command that reads the project
says a key within thirty days of its day and refuses one past its `GRACE`,
which nobody can renew any more and to which the vault is still encrypted.

*Amended 2026-12-20 by [0082](0082-no-compatibility-before-1-0.md): the move below is removed --
no command opens a vault sealed under a passphrase beside a project, and
no first administrator takes one over; and a project's vault that keeps no
anchor is refused where it is opened, the `vault-unanchored` warning gone.
What follows records what was built.*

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
the way (*amended 2026-12-20:* no longer -- that read went under the
owner's rule of 2026-12-14, no compatibility before 1.0, and such a vault
is refused as any that does not open). `atomos vault passphrase` is gone.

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
- **The recovery key in BIP-39's words.** Twenty-four words of a list of
  2048 are friendlier to read aloud, but the list is a file to carry with
  its own licence, its checksum is eight bits -- one wrong word in 256 goes
  through -- and a word half remembered is easier to mistype than a group of
  four. Bech32m's checksum finds every mistake of four characters and is
  the encoding `age` writes its keys in.
- **The recovery key in base32 with a digest after it.** RFC 4648's
  alphabet keeps `0`, `O`, `1` and `I` apart only by the reader's care, and
  a truncated digest finds a mistake by chance, not for certain.
- **The recovery key split among custodians (Shamir).** Rejected by the
  owner (Q-384): one key, printed, in a safe.
- **Moving on first opening, to the list the file says.** No step to
  remember, but the recipients would be taken unseen from a file anyone
  with write access can change: whoever holds the old passphrase would
  encrypt every secret to a list an attacker wrote.

## Consequences

- A person's `id_atomos` signs Git commits with `gpg.format ssh` and
  `ssh-keygen -Y`, and `atomos admin init --sign-commits` sets that up.
  (*Superseded 2026-12-30:* removed; see the amendment at the end.)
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
- A project made by `atomos init` has a recovery key from its first commit;
  one made before gets it by `atomos admin recovery-key`. Its paper is the
  one copy: lost, it is replaced by an administrator with `--rotate`.
- A use of the recovery key is dated by its user, as a renewal is, and a
  paper copied before it was replaced opens the vault as it was then: the
  residual risk R2 of the administrators' page.
- FIDO2 holding the key (a TPM never does: Q-349 as amended 2026-12-24),
  reads through a Management Server logged
  and devices' chain of trust (M18.27) are not built.

**Changed 2026-12-22 ([decision 0270](0270-one-password-policy-enforced-through-the-login-daemon.md)):**
the passphrase's rule of twelve characters, not one or two repeated, gives
way to the one password policy's standard: fifteen characters at least, not
on the list of compromised passwords every release ships, nor made of
`atomos`; and already in its normal form, as OpenSSH reads the same file
and compares bytes.

**Amended 2026-12-24 (the recovery engine, roadmap M4.166; the owner's
order D-20261224-0138: "one engine for all, never double logic"):** the
recovery key is no longer printed in Bech32m. It is a code of the one
engine every recovery code of atomos is made, written, shown, read and
derived by, `atomos-recovery`, of its kind `ProjectRecoveryKey`:

- **Words.** 24 words of a list of 2,048 carry a byte of the code's kind
  and version and 256 secret bits; three Reed-Solomon check words over
  GF(2048) follow, bound to a header the reader knows and nobody types --
  `atomos`, the kind, the version, the language. 27 words, shown in nine
  numbered rows of three under the kind's own title ("PROJECT RECOVERY KEY:
  opens <project>'s machines and backups") and the words' language named
  by its English name (`Words: English`). The command line writes them in
  English; a German list (dys2p de-2048) is the engine's too
  (`Words: German` where it is shown), and the secret is written from its
  bits, so a language changes the words and not the key.

  > **Amended 2026-12-31** by
  > [decision 0413](0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md),
  > point 6 (the owner, D-20261227-1936-3: the command line is English
  > throughout, whatever the person's language; block recoverywords,
  > roadmap M3.396): the words' language is named in English alone, by the
  > one name atomos gives a language, as everything else the command line
  > says; the paragraph above says so.
- **The key is derived, not printed.** Its Ed25519 seed is HKDF over the
  code's 256 bits, labelled `atomos recovery v1`, the kind, the scope and
  `ssh-ed25519`. The scope is recorded in the signed `recovery` block
  (`scope`): the project's name the day the key was made, so that a rename
  changes nothing; the same paper typed into another project, or read as
  another kind of code, makes no key of this one. A code is
  verified against the public half the project's file lists, and nothing
  of it is stored anywhere.
- **Written by hand.** The paper is the person's own handwriting from the
  screen, never a printout through a spooler, which keeps what it prints
  (CUPS a day by default). A printed blank sheet of the same layout, and a
  printer that holds the words in memory alone (the secret job), are the
  engine's print rules; the command line offers the blank sheet
  (`atomos admin recovery-key --blank-sheet <file>`), not the secret job
  yet.
- **Typed back before it is made.** The words are typed back from the
  paper, whole, before anything is committed: no key is derived into the
  project's file or the vault until the ceremony is `Confirmed`, and the
  types allow no other way -- only a `Confirmed` code commits, and only a
  `Committed` one derives the key. A wrong word names its place, not its
  value; a stop before the confirmation, or a third mistake, leaves the
  project as it was. A first key is begun only with the project's record's
  proof that it holds none (`Unrooted`); a replacement only by an
  administrator.

This answers each reason the alternatives above gave against BIP-39's
words. **The list's licence:** BIP-39's English list is MIT and dys2p's
German list BSD-3 (or CC0, or the Unlicense), both on the allowed list,
carried as data files with their notices. **An eight-bit checksum:** three
check words over GF(2048) make a code of distance four -- any three wrong
words are found for certain, or one is corrected and named ("word 14 is
probably 'alarm'; correct your paper too") and two found -- stronger than
Bech32m's four characters, and the code's own byte of kind and version and
the derived public half catch what a correction would hide. **A word half
remembered:** a word is known by its first four letters, a word that is
none is refused at its place, and words are read aloud and copied by hand
with fewer mistakes than groups of characters, the mistake then located.
The project's file, its signatures and the vault's recipients are as
above; only the private half's form and derivation changed, and nothing
reads the former form ([decision 0082](0082-no-compatibility-before-1-0.md)).

## Amended 2026-12-30 (adminseed, M18.45, Q-491)

Git commit signing is removed. Administrators never use Git (Q-491, the
owner, 2026-12-16): what they publish, `atomos publish` writes, signs and
hands over, as signed entries of the project store's ledger (roadmap
M9.43), and no push hook checks a commit (M9.21 dropped 2026-12-16). So
`atomos admin init --sign-commits`, the module of atomos-cli that wrote
Git's signing configuration and re-wrote it on a renewal, the commit check
`atomos_vault::administrator::Commit`, its fixtures, its fuzz target
`read_commit` and the oracle tests that had Git sign with the key are gone,
with no replacement and nothing kept for a project that used them
([decision 0082](0082-no-compatibility-before-1-0.md)). What this record
says of a commit's signature above -- the namespace `git`, the `gpgsig`
header, the committer's day, and that Git's SSH signing reads the key --
is the record of what was built, and decides nothing any more. The key,
its admissions and renewals, their namespaces and the vault are as above.

## Amended 2026-12-30 by [decision 0452](0452-the-administrator-s-seed-file.md) (adminseed, M4.19)

Beside the key file lies the administrator's seed file, `<key file>.seed`,
under the same passphrase: 32 bytes sealed under the vault's Argon2id and
AES-256-GCM-SIV, from which the composite signing pair, the HPKE pair and
the SSH login key are made. `atomos admin init` makes it with the key, or
for a key made before it. A passphrase made now is the standard's
`Passphrases` row: eleven words proposed, or the person's own of 15
characters at least, not on the blocklist, as decision 0270 already asked
of the key's. The entry in the project's file names the seed's public
keys (`signing`, `recipient`, `login`) beside the key, outside what the
admission signs, and the register's grants and renewals carry them. The
key file of this record stays, in its PKCS#8 form, until its last use has
moved to the seed's keys (M4.18, M4.20); M4.20 removes it with scrypt and
CBC.

**Amended 2026-12-31 (leaverrotation; roadmap M18.23, built; decision
[0057](0057-the-administrators-trust-model.md): "atomos lists exactly the
secrets to change, and changes those it generated itself", "leaving
rotates what the leaver could read"):** what the consequence above left
to M18.23 is built. A departure from the vault -- an administrator
removed who held `full`, one appointed anew without it, or the recovery
key replaced -- is one act. Before the passphrase that confirms it, it
says what the one who left could read and what it does with each: every
entry and compartment the vault holds as they leave it, and every entry a
person took out, which the vault keeps sealed, out of sight, until its
name is set again, as it holds still where it is used (the coordinator's
ruling of 2026-12-31 on leaverrotation's review, decision 4 (a)), since
every departure before made anew what it could in its own act. So `atomos
vault delete` destroys an entry atomos made, and keeps one a person put
in sealed, to every administrator -- those admitted later too -- until
its name is set again: by the rule below an entered secret's line closes
by its new value, and the old value is what a new one is compared with
while a line is open (the reading of ruling 4 (a), its review's decision
1 (a)). One no device uses any more is no line nobody can close (the
coordinator's word on that decision, 2026-12-31), and closing it is an
act of its own, never the repetition of the same command (the
coordinator's ruling of 2027-01-01 on interdiff5's decision 1): deleted
again, an entry so kept changes nothing, and the command says what is
open of it and the act that closes it. `atomos vault close <entry>`,
confirmed by the entry's name -- typed at the terminal, or
`--yes=<entry>` where nobody is there -- is its administrator's act that
it is used nowhere any more: it destroys its values and closes its lines
in one write of the vault, as a device's line closes once it is taken out
of the project, and keeps each as a closed line of the record -- who
closed it and when, signed by their key over all of it -- which `atomos
vault list` shows, naming who closed it by the administrator the project
lists with the key that signed it -- or as the recovery key, which is no
person's -- never by the name the line gives itself, and a key no
administrator holds now by its fingerprint alone. In the same write as
the vault sealed anew, atomos makes anew every key the project's machines
derive, by its kind's own way, the SSH host authority at once (no
transition keeps the one they read trusted, decision 0268), its public
halves beside the project's keys with it -- but a machine's receiver's,
which `atomos publish` takes the machine by alone (decision 0098): made
anew in the act, it would cut the machine off from every push. A
workload's secret atomos made -- a service's password, a database's
credential -- has its next generation staged in the same act, as `atomos
key rotate workload-secret` stages it. What atomos cannot change alone
stays open in the vault itself, one line a thing after the entries and
before the compartments, in the clear as the names are and under the seal
as every line is:

```text
open entry <name> <generation> <instant> <fingerprint> <name of who left>
open compartment machines/<machine> <instant> <fingerprint> <name>
open machine <machine> <instant> <fingerprint> <name>
open peer <network>/<device> <instant> <fingerprint> <name>
closed <open line's words>\t<instant> <fingerprint> <signature> <name>
```

-- an entry whose values up to that generation they could read, a
machine's compartment (its pools' keys are derived from it), a machine
that runs a version from before, and a device outside atomos given an
access's server key made anew. Done is a fact, never a word or a time: an
entry's line goes when the vault keeps none of the values it names (a
value written anew, those generations retired, an entry atomos made taken
out -- a person's, taken out, holds still where it is used, and its old
value set again closes nothing, until it is closed by `atomos vault
close`), a compartment's once its pools' new encryption root is proven
(roadmap M19.40; taken away, it closes nothing: the machine runs on the
passphrase read, and the pools keep their root), a machine's once it
runs, marked good, a version `atomos publish` built in the same run --
what that build read held the departure, and an instant is information,
never evidence (the amendment of 2026-12-30) -- and a device's once its
router's version no longer names it -- one given its new profile stays
open until its answer under the new key is read (01-wireguardpeers).
`atomos vault list` shows what is open, each with its next step, with no
passphrase.

