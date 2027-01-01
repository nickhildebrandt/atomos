# The administrators, as built

The model is [decision 0057](../decisions/0057-the-administrators-trust-model.md);
the formats are [decision 0060](../decisions/0060-the-administrators-keys.md).
This page is what M18.24, M18.25, M18.28 and M18.29 built of it, and what is left.

## Who is an administrator

A person listed in the project's file, under `administrators`, with their
public key -- and nothing else says so: not Identity (Q-392), not a
database, not a service. The list is part of the repository, changed and
reviewed as any line of the configuration is
([the schema](../schema/README.md#the-projects-administrators)).

```
administrators:
  - name: ada
    key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGYjmK9wPvfr8PY2yvbuC9zknKIo4t9Hz1GCG4HsHDjv
    created: 2026-12-12
    expires: 2027-12-12
    admitted:
      by: ada
      signature: |
        -----BEGIN SSH SIGNATURE-----
        ...
        -----END SSH SIGNATURE-----
```

Each entry is a key, the day it was made and the day it stops signing, a
year later (Q-389), and who admitted it with their signature over the
entry. The project's first administrator admits themselves; every other is
admitted by an administrator whose own admission leads back to the first.
An entry with no `admitted` is a person who asked, and is none yet.

The list is checked as the project is read -- each refused at its field: a
key twice, a key held before held again, a key that is not Ed25519, a day
the calendar does not have, an `expires` not after `created`, an admission
by nobody listed, not the admitter's signature, over another entry, or
leading back to no first administrator -- or to the recovery key -- a
second who admits themselves, and a renewal that is not the key before's
signature over the next entry, made while it renewed (below). Every command that reads the project's machines --
`validate`, `build`, `test` -- says each key that expires within a month,
and refuses one past the month after its day ([Renewing a key](#renewing-a-key)).

## The key

One key for the person, whatever project they administer: `atomos admin
init` makes it the first time, at `~/.ssh/id_atomos` or `ATOMOS_ADMIN_KEY`,
under a passphrase asked twice, and opens it every time after. It is an
Ed25519 key that OpenSSH reads as it is: `ssh-keygen -y` prints its public
half, and `ssh-keygen -Y sign` signs with it. It signs no Git commit:
administrators never use Git (Q-491). What they publish, `atomos publish`
writes, signs and hands over, as signed entries of the project store's
ledger (M9.43); the commit signing built before went with M18.45.

## Joining and leaving

```
ada$  atomos init --administrator ada --mail ada@example.org   # ada its first, `full`
anna$ atomos admin init anna --mail anna@example.org           # anna asks; commit and push
ada$  atomos admin add anna --right full                       # ada admits her; commit and push
ada$  atomos admin set anna --right diagnostics                # ada narrows what anna holds
ada$  atomos admin remove anna                                 # anna leaves
```

Anna is admitted where the project writes its plane: a project without one
has one administrator (the owner, D-20261225-0852 and D-20261229-2152-16),
and `atomos admin add` refuses a second person there before anything is
written, as `atomos validate` refuses a file that admits one.

Each administrator holds rights of atomos's fixed catalogue ([decision
0096](../decisions/0096-the-administrators-rights.md)): `full`, which the
first administrator holds, or any of `rollout`, `enrol`, `diagnostics` and
`lock`, each for the whole project or `:machines=` or `:sites=` and their
names. Only an administrator who holds `full` -- an owner -- admits,
re-appoints and removes another, publishes and opens the vault.

`add` is the admitter's key signing the new entry and then its appointment
-- mail, `--external`, every `--right` -- and, where it grants `full`, the
vault encrypted to the new key as well; `--key` lists and admits a person in one step from
the public key they sent. `remove` takes the entry out, re-signs with the
remover's key every admission the removed one made (the remover becomes
the first where the removed one was), encrypts the vault anew to a new key
for those who stay, and lists every entry of the vault with how it is made
anew. An administrator is removed by an owner; one who admitted nobody,
founded nothing and signed nothing of the recovery key may remove
themselves, at once.

## Renewing a key

A key expires a year after it was made (Q-389). Expired, it signs nothing
new -- `admin add` and `remove` refuse it as the admitter, and a publish
will (M9.21) -- and what it signed before stays valid, judged by the list of
its day. Its holder renews it with `atomos key rotate administrator`:

```
ada$  atomos key rotate administrator         # a new key, signed by the old
```

- **A new key, under the same passphrase**, signs nothing until the old one
  has signed its entry: the entry takes the new key, today and a year on,
  and keeps the old key under `renewed` with the old key's signature over the
  new entry, in the namespace `atomos-administrator-renewal` -- not an
  admission's.
  The admission stays as it was, over the entry as it was admitted, the
  first of `renewed`, so that the chain from it to the key held now is
  checked link by link as the project is read: each renewal the key
  before's, over the next entry, made on a day it renewed on, to a key not
  held before by anybody.
- **Every admission the person made is signed again** with the new key,
  over that entry as it is now, and that entry's own `renewed` goes: the
  admitter vouches for the key it holds today. An entry's chain is therefore
  as long as the renewals since its admitter last acted, and the first
  administrator's -- whom nobody admits -- grows a line or so a year.
- **The vault is encrypted anew**, to a new key of its own, for the same
  administrators with the new key in place of the old; the vault's
  recipients must be the file's list first, as for `add` and `remove`. The
  person renewing their own key vouches for no fingerprint: it is the key
  they just made, and nobody else's is changed.

**What a renewal is held to**, as the project is read, and by `Administrator`
in `atomos-vault` for whatever else checks one:

- **A year at most.** Every key's `expires`, an admission's and each
  renewal's, is at most a year after its `created` (`Administrator::bounded`):
  a longer one would let a renewal backdated into the grace of a key long
  expired reach today in one step.
- **No day to come.** `validate`, `build` and `test` refuse a key, held now
  or before, whose `created` is after today (`Administrator::made_by`).
- **Forward only.** A renewal's key is made no earlier than the key before
  was, and before that key expired or within its grace.
- **One successor per key.** A key is in the whole list once, as an entry's
  key or in any `renewed`: a key renewed to two successors -- a fork -- or a
  chain written anew beside the one signed is refused at its second place,
  naming the first.

**A month after the day.** An expired key still renews itself for
`GRACE`, thirty days: the longest absence a person's year commonly has -- a
holiday, an illness -- so that a reminder missed while away does not cost
another administrator's admission, and no longer, as a stolen key and its
passphrase could renew themselves in that month as well. Together with the
month of reminders before the day, a person has two months to act. Past it,
`atomos key rotate administrator` refuses, and so does every command that reads the
project: another administrator removes the person and admits the new key
they ask with, or the recovery key does ([below](#the-recovery-key)). The day a renewal was made
is the day its entry says, as with every signature that carries no time of
its own: what that leaves open, and what bounds it, is the
[residual risk](#residual-risk) below.

**Reminders.** `validate`, `build` and `test` say, at the end, each
administrator whose key expires within thirty days or has expired and still
renews itself, by name and day
([`administrator-key-expiring`](../warnings/administrator-key-expiring.md),
[`administrator-key-expired`](../warnings/administrator-key-expired.md));
the person at the keyboard, whose key's `.pub` the list names, is told in a
warning of their own, in capitals
([`own-administrator-key-expiring`](../warnings/own-administrator-key-expiring.md)).
`atomos admin list` shows every administrator's day.

**One key, several projects.** The key is the person's, whatever project
they administer (Q-349). The first project renewed makes the new key and
keeps the old one beside it as `id_atomos.previous`; `atomos key rotate administrator` in
each other project finds that project listing the key before and carries the
new one there, signed by the old -- until the key before's month after its
day is over. The key before goes at the next renewal.

**A key believed stolen is not renewed: its holder is removed and admitted
again.** A renewal is signed by the old key, so whoever holds that key can
make one as well; and the old key keeps what it could read in the vault's
history. Another administrator runs `atomos admin remove <name>` -- which
takes the person's whole chain out, encrypts the vault anew without it and
lists every secret to change -- and admits the new key the person asks with,
`atomos admin init` and `atomos admin add`.

**The key before is forgotten** once every project the person administers
has been renewed: `atomos key retire administrator` takes
`id_atomos.previous` away, and refuses where the project still lists it; each
renewal's summary says so.

**Whole or not at all.** The new key, the project's file -- read again as a
project, renewal and all -- and the vault -- opened again with the new key
and held entry by entry to the old -- are made and checked before anything
is written; then each file is written beside itself and renamed over it:
the project's file, the vault, the key before, the public key, the key. A
failure puts back what was written before it. The new key waits as
`id_atomos.renewing` until it is in place, so that a run cut short between
two renames -- the power gone -- is finished by the next `atomos key
rotate administrator`, which finds the project naming that key; one cut short before the
project named it is begun anew.

### Residual risk

What the rules above narrow and do not close, with the decided handling, as
[the build sandbox's residuals](../build/sandbox-security.md#residuals) are
written.

| | What | Effect | Handling |
| --- | --- | --- | --- |
| R1 | A renewal's day is its renewer's word: the signature carries no time, and without a Management Server nothing with a clock of its own sees the renewal before it is in the list | An old key that leaks -- from a backup, a machine given away -- can be chained forward: a renewal backdated into its month of grace, signed by it, then another by the new key the same way, a year at a time, to today; the chain reads | Bounded: a year at most per key, no day to come, forward only, one successor per key, each refused where the project is read and tested (`a_backdated_chain_is_held_to_a_year_a_link_and_to_today`, `a_key_renewed_twice_or_a_link_rewritten_is_refused_naming_both_places`); every renewal is a commit in a history the other administrators pull and see; `atomos admin remove` takes the person's whole chain out at once. Closed where there is a Management Server: its push hook is the clock, and refuses a renewal dated more than a day from it and a link rewritten (M9.21), and devices take only what it let in (M18.27). Recommended for every project where a leaked old key matters, by the risk analysis; accepted without one, the owner's decision pending (Q-389) |
| R2 | The recovery key's paper is a bearer token, its uses are dated by their user, and a read with it is seen by nobody | Whoever holds a current paper admits whom they like, and dates the use as they like; whoever reads its words opens the vault, and with a device's disk or a copy of its ESP that device's unlock key, and so its vault and pools; a paper copied while it was current stays a secret of that day's vault | Bounded, for the acts it signs: every use is recorded, signed and said by every build until an administrator who holds `full` signs that it was right, and told to every other administrator with who signed it and why; the paper is replaced with `atomos key rotate recovery`, after which what the old key signs is refused unless its replacement covers it -- a leaked old paper admits nobody, whatever day it writes -- and the vault is encrypted anew; removing the administrator who vouched for the key is refused without replacing it. Bounded, for a read, by the paper's custody alone: the vault and a device's escrow open with the words offline, a computation on a copy that reads no clock and writes nothing, so that no record, warning or notice follows it (attack-r61-1); the manual asks that the paper never be photographed or scanned, and be kept in a sealed envelope whose seal is checked. What stays: a paper copied before it was replaced opens the vault as it was then, as a removed administrator's key does; every device installed from an image built while the old key was the project's keeps its unlock key escrowed to the old paper until that device's escrow is renewed, and an older copy of its ESP keeps it for good; and the day of a use is its user's word. Closed where there is a Management Server: its push hook is the clock a use is dated by (M9.21) |
| R3 | The project's file and its vault put back together, to a state both had | The vault's anchor holds the file to who the administrators were when a holder of its key last wrote it -- and a vault and file put back as a pair agree: a recovery block from before a rotation, with the vault of that day, opens and builds; so does a list from before a removal. Only Git's history shows it, or a Management Server that keeps what it let in | Bounded: the pair is a commit, signed, that the other administrators pull and see going back; a vault put back is the vault of that day, encrypted to its recipients then and to no one admitted since, so whoever puts it back loses what was set after; what was rotated since is no secret of it. Closed where there is a Management Server: its revocation list and the signed history it keeps refuse a list, a recovery key or a vault older than the last they let in (M18.27) |

<!-- R2's read and its devices are said as the product does them today: where
the answer to attack-r61 D1 (attack-r61-1) or to esc-1 changes what the
paper reaches, or 04-escrowrotation renews the devices' escrows, the block
that does it rewrites this row. -->

## The recovery key

One key stands beside the administrators (Q-384): **the recovery key**, made
by `atomos init`, its words shown once and written on paper by hand, kept in a safe. It is a single
key, never split -- no Shamir, no custodians. It is what is left when every
administrator is gone: a key lost, a person who left, a laptop wiped. The
vault is encrypted to it, and it admits an administrator.

```
ada$  atomos init --administrator ada --mail ada@example.org   # shows the recovery key once; typed back
      ...every administrator gone...
bert$ atomos admin init bert --mail bert@example.org           # bert asks; commit and push
bert$ atomos admin add --recovery bert --right full            # the paper typed in: bert admitted
bert$ atomos admin remove ada                 # the key that was lost, taken out
```

**Written by hand, not kept.** The key is a code of `atomos-recovery`, the
one engine of every recovery code: 27 words of BIP-39's English list in nine
numbered rows of three, under the title "PROJECT RECOVERY KEY: opens
<project>'s machines and backups" -- 24 that carry the code's kind and 256
secret bits, and three Reed-Solomon check words bound to its kind, which
find any three wrong words for certain or correct one and name it ([decision
0060](../decisions/0060-the-administrators-keys.md), as amended 2026-12-24).
The Ed25519 key is derived from the code for the scope the project's file
records with it -- the project's name the day it was made, kept through a
rename -- so the same paper opens no other project, and a renamed one
still. The person writes the words by hand, never through a printer, whose
spool keeps what it prints; `--blank-sheet-output <file>`, of every
command that shows the words -- `atomos init`, `atomos key create
recovery`, `atomos key rotate recovery` and `atomos admin remove
--rotate-recovery` -- writes the emergency sheet first, a file of PDF
for any printer: the project's name, domain and root, the layout's 27
boxes with no word, where the paper is kept, and the cold-start card
after it (roadmap M18.28). Each print is recorded under
`recovery.printed`, signed by the administrator who printed it, and a
sheet that says what the project no longer is is said as
`emergency-sheet-outdated`. The sheet `atomos init` writes names no root,
made after it by the first build that needs it; a sheet of the same words
printed again, and the warning for one that names no root where one is
read, wait for roadmap M18.66.
**Typed back before anything is made:** the 27 words are typed back from
the paper, whole, and only then is the key derived into the project's file
and its vault; a mistake names its place and never a word, and nothing
typed or a third mistake ends it with the project as it was. They are typed
back on one line or several, in either case, with the rows' numbers or
without, a word by its first four letters; a word that is none is refused
at its place, one word miscopied is corrected and said ("word 14 is
probably 'alarm'; correct your paper too"), two are refused, and a code of
another kind or project is refused saying what it is -- and nothing
changes. atomos keeps it nowhere: not in the project, not in the vault, not
on the disk -- unless `--recovery-key-output <path>` names a file for its
words, which is written for its owner alone and never over another; with
no file named they are shown on a terminal alone, never down a pipe
(CLI-044) --
first, and taken away again where the project's file or its vault cannot be
written after it, both put back as they were: no file holds a key the
project does not name.

**In the project's file**, under `recovery`, stand its public half, the
day it was made and its scope, vouched for by the administrator who made it -- their
signature over it (`atomos-recovery-key`): it is a root of the admissions
beside the first administrator, and the vouching, like an admission, is
signed again by whoever removes that administrator, or by their key renewed
([the schema](../schema/README.md#the-projects-recovery-key)).

**A recipient of the vault.** The vault is encrypted to the recovery key as
to an administrator, so that it opens with every administrator gone. Whom
the vault is encrypted to is still the vault's to say: `admin add`, `remove`,
`key rotate administrator` and `vault init` hold the vault's recipients to the
administrators the file admits **and** its recovery key, by fingerprint,
and refuse a difference, naming it; `remove` and `key rotate administrator`
encrypt anew to the
recovery key too, and `vault init` names it for the person to vouch for
beside the administrators.

**Admitting with it.** `atomos admin add --recovery <name>` admits one who
asked, or one given with `--key`, with the recovery key typed in -- or read
from `--recovery-key-file` -- in place of an administrator's: its signature
admits the entry (`admitted: { by: recovery, … }`), the vault, opened with
it, is encrypted to the new key as well, and no administrator's key is asked.
A key that is not the project's recovery key is refused before anything is
written.

**Every use recorded and said.** The same command writes the use under
`recovery.used` -- the day, whom it admitted, their key's fingerprint, and
the digest of the admission's signature, so that the record names that
admission and no other -- signed by the recovery key
(`atomos-recovery-use`). The project is refused where an entry admitted `by:
recovery` has no such record, or one dated before the entry's key was made;
so a use is never written without one. `validate`, `build` and `test` say
every use ([`recovery-key-used`](../warnings/recovery-key-used.md)) until
an administrator who holds `full` confirms it -- the one the use admitted
too, as no act asks a second person ([decision
0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md)).
Until the work roadmap M3.113's note of 2026-12-27 names lands, the
confirmation is still refused from the administrator the use admitted and
from one whose admission leads back through that use or through another
nobody confirmed:

```
carl$ atomos admin confirm bert --because "ada's laptop was wiped, and nobody else administered it"
```

The confirmation stands in the use's own record, `by`, `because` and
carl's signature over the use and the reason
(`atomos-recovery-confirmation`): one written by hand is refused, and so
is one by an administrator who does not hold `full`. Confirming ends the
warning, never the telling: every other administrator is told of the use,
confirmed or not, with who confirmed it and why -- each computer's next
command says a confirmed use once, as the note
[`recovery-key-use-confirmed`](../warnings/recovery-key-use-confirmed.md). A confirmation is its
administrator's word: removed, they take it with them, and the use is said
again until one who stays confirms it; renewed, they sign it again with
the new key.

**Made for a project that has none**, by `atomos key create recovery`: an
administrator vouches for it, the vault is encrypted to it as well, and it
is printed -- refused where the project has one.

**Replaced** by `atomos key rotate recovery`, signed by an administrator:
the new key in the old one's place, vouched for by them; the old one kept
under `rotated` with the day it was replaced, by whom, and how many uses
stood then (`uses`); and the administrator's signature over the old key,
the new and the digest of those uses (`atomos-recovery-rotation`), which
links the old key to the new. Each link is checked as the file is read: a
`rotated` key no administrator signed for is refused, so that nobody who
writes the file adds a key of their own. What a key replaced signs is taken
only where its replacement covers it -- those uses, and the admissions they
name -- and refused otherwise, whatever day it says: a leaked old paper
admits nobody, backdated or not. The vault is encrypted anew, to a new key
of its own, for the administrators and the new recovery key, so that no
copy of the old paper opens the vault as written from then; the vault as
committed before still opens with it. What the replacement leaves: every
device installed from an image built while the old key was the project's
keeps its own unlock key escrowed to the old paper on its ESPs until that
device's escrow is renewed, so that the old paper with the device's disk or
a copy of its ESP opens that device's vault and pools; and an older copy of
an ESP keeps the escrow whatever is renewed. The summary lists every entry
of the vault with how it is made anew, for where the old paper may have
been seen, and names those devices by the machines the project lists with a
vault, and, as no list names them, every device of a machine it no longer
lists so. The replacement's signature, like the vouching, is signed again
by whoever removes its administrator, and by their key renewed.

<!-- What a replacement leaves on the devices is said as the product does it
today: whether a device gets a new key of its own after it is the owner's
question esc-1, and 04-escrowrotation renews the escrows; the block that
changes either rewrites this paragraph, the summary's row and the pages
that say the same. -->

**Removing who vouched for it.** The administrator who vouched for the
current key may hold its paper. `atomos admin remove` refuses to remove them
unless `--rotate-recovery` is given, which replaces the key in the same
command before the removal -- shown, or written to `--recovery-key-output`
-- so the old key is no recipient of the vault any more. Every other removal
says, under *To rotate*, to replace the recovery key where the person ever
saw its paper.

## The project's vault

`atomos.project.vault`, committed beside the project's file, holds every
secret of the project. It has one key, and that key is encrypted to each
admitted administrator's key -- a line each, `recipient <fingerprint> …`
-- so any administrator opens it with their own key and passphrase, and no
passphrase is shared (Q-350). Every administrator reads every secret
(Q-393). A machine's own vault, made from it at every build, stays sealed
under the machine's own passphrase, which the project's vault keeps.

What a removed administrator could read, they may have kept: `remove`
encrypts the vault to a new key, which no copy they kept opens, and says
each entry to change -- what atomos derives with `atomos key rotate`, a
person's secret with `atomos vault set` once it is changed where it is
used, a machine's own passphrase when the machine is installed anew.

**Its list is vouched for.** The file is unauthenticated -- its first
administrator is the root of the admissions, and anyone who can write to
the repository can write a list of their own -- so `atomos vault init`
names each recipient with their fingerprint and makes nothing until the
person making it vouches for them: `yes` on the terminal, or
`--fingerprint` for each and no other where nobody is asked or under
`--yes`. A vault of another form beside the project -- one sealed under a
passphrase, as a project's was before decision 0057 -- is opened by no
command and taken over by no first administrator: nothing before 1.0 is
migrated ([decision 0082](../decisions/0082-no-compatibility-before-1-0.md)).

**The vault says whom it is encrypted to**, and only a holder
of its key changes it. `admin add` and `admin remove` compare the file's
administrators with the vault's recipients first and refuse any
difference, naming it; `remove` encrypts anew to the vault's own
recipients, the one leaving aside. `admin add` of a person who asked shows
their key's fingerprint, as the file has it, and signs nothing until it is
vouched for -- a key swapped into a pending entry is found there.

**And it keeps who the administrators are**: an anchor, sealed with the
vault's key on a line of its own after the recipients -- the first
administrator's key, every admitted administrator's, and the recovery key
with its generation, how many times it was replaced, each by fingerprint.
Every command that writes the vault writes the anchor from the project's
file as that command leaves it; wherever the vault is opened -- a build, a
test, every command that reads or writes an entry or an administrator --
the file is held to it, and any difference is refused, naming it: a recovery block put back
from before a rotation, signed and valid on its own; an entry written into
the list by hand, or admitting itself; an administrator the vault does not
know. A file cannot refuse its own earlier state; the vault, which only a
key holder writes, can. A vault that keeps no anchor is refused where it
is opened: every project's vault atomos writes keeps one, and none of an
atomos before is read (decision 0082). What stays -- the file and the vault put back
together -- is [R3](#residual-risk).

## Left

- The key on a FIDO2 key, optionally (Q-349; never in a TPM, as amended
  2026-12-24: a key in a TPM is the machine's, not the person's).
- Plans and publishes signed and checked, as signed entries of the project
  store's ledger (M9.16, M9.39, M9.43).
- Reads of the vault through a Management Server logged (Q-350).
- What atomos generated changed by itself when an administrator leaves,
  rather than listed (M18.23).
- Devices verifying the list's changes by a chain of trust, the recovery
  key's admissions among them (M18.27).
