# 0349 — The project ledger: one statement form, a closed catalogue of kinds, verification at a position, the rights folded from the ledger

**Date:** 2026-12-24 · **Status:** amended; accepted 2026-12-24 -- the
builder's (block projectledger, roadmap M9.39), under the owner's Q-491 (the project's own
store and ledger, 2026-12-16), his answers to research `project-store.md`
§10 Q2 (the administrator list as signed acts in the ledger, "Genau",
2026-12-16 ~15:25) and Q3 (a former administrator's name and mail kept
three years, ~15:35), the coordinator's R8-5 (one engine, `atomos-ledger`,
2026-12-22) and integration review IR-15 (one statement format, which no
row carried); amended 2026-12-27 against 0379 (block ledgeronregister:
who may sign is the admission register's alone) and by the owner's
D-20261227-1912 (every act its actor's alone) · **Paragraphs:** §4,
§5, §5d · **Builds on:**
[0307](0307-atomos-ledger-the-one-log-engine.md),
[0060](0060-the-administrators-keys.md),
[0096](0096-the-administrators-rights.md),
[0097](0097-the-velocity-brake.md) · **Amends:**
[0060](0060-the-administrators-keys.md) (where its statements stand: the
register's and the ledger's facts, 2026-12-27),
[0097](0097-the-velocity-brake.md) (which count lives in the register and
which in the project ledger, 2026-12-27) · **Amended by:**
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(2026-12-27: the administrators, the recovery key and every device's
standing are the register's acts, never the ledger's kinds; an entry's
actor asked of the register at the head it names); the owner, 2026-12-27
(D-20261227-1912: no act needs a second administrator's approval -- no
`approval` kind, no incident acknowledged by a second administrator,
no four eyes, one signature an entry); block onestatement, 2026-12-31
(roadmap M9.109: the register's acts and the update manifest are kinds of
this form, one pair of bounds, one reader)

> **Amended 2026-12-31** (block onestatement, roadmap M9.109; the
> coordinator's ruling of 2026-12-27 below, and ledgeronregister's
> review, finding 1): **one signed text form.** The register's act is a
> statement of this form in the namespace `atomos-register/<kind>`, its
> kind line gone into the namespace (fields `project`, `id`, `subject`,
> then its kind's); an update's manifest is one in
> `atomos-update/manifest` (decision 0067). The form has **one pair of
> bounds**: at most 65,535 bytes with its signatures, and at most 8
> signatures (the act's count of 8 kept, the act's 64 KiB and the
> manifest's 64 KiB and 4 KiB of signatures given up), both held where
> the signatures are held apart from the lines by their mark alone
> (`atomos_statement::separated`), before any signature is checked. That
> split is the first step of the one reader for every kind: a reader that
> must check before it reads (the manifest, REQ-SIGN-215) checks the raw
> bytes and reads the lines after (`Statement::read`); a ledger reads
> them at once (`atomos_statement::read`) and asks who may sign by the
> kind. A field's value may be 32 KiB, half a statement (an act's right on
> 256 machines of 63-letter names is 16,416 bytes, its TPM certificate or
> public area of 4,096 bytes 5,464 in base64); a kind holds its own
> fields below it -- the project ledger keeps the 1,024 bytes it had, an
> act's kind unknown to its reader 1,024 too -- so that nothing either
> former reader refused is taken. Every name an act carries follows the
> one grammar of names (`atomos_brake::kept::is_name`). The act's reader
> of its own form and its fuzz target (`read_register_act`) are gone; the
> brake's approval goes with D-20261227-1912 (block 01-onepermbrake), no
> kind made for it. No compatibility (decision 0082): an act or a
> manifest of the former forms is refused.

> **Amended 2026-12-27** against
> [decision 0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
> (block ledgeronregister; roadmap M9.39). 0379 puts every decision on
> whether a subject is admitted -- an administrator's key granted, renewed,
> scoped, suspended or removed, the recovery key named, a device admitted,
> named, placed on a network, locked or revoked -- in the admission
> register alone (its item 1, replacing Q-491's administrator list and
> Q-486's directory, as Q-486 and Q-487 are amended); this record had made
> them kinds of the ledger and folded the rights from them. So:
>
> - **The kinds `admin.admit`, `admin.renew`, `admin.remove`,
>   `admin.grant`, `recovery.key`, `recovery.acknowledgement` and
>   `directory.*` are no kinds of the ledger**, and the rights folded from
>   them, with the genesis entry, a removal's voucher rule and the uses of
>   the recovery key waiting for an acknowledgement, go with them. The
>   catalogue is `version`, `publish`, `vault.write`, `incident.open`,
>   `.record`, `.close`, `lock.raise` and `erase`, each with the one actor
>   the table below gives it, as amended here.
> - **Every act is its actor's alone** (the owner, 2026-12-27 about
>   19:12, D-20261227-1912: no act of atomos needs the approval of a
>   second administrator, publications included). The kinds `approval`
>   and `incident.acknowledgement` are no kinds of the ledger, a
>   publication carries no approvals, and no entry asks four eyes (ended
>   by D-20261227-1912), the recovery key's consent or decision 0097's
>   "not one the actor added in the last day". An entry carries one signature, its actor's: a second
>   is refused where the entry is read, so that the old form is never
>   written again. Any one owner closes an incident -- the one it
>   concerns included -- with a sentence why, the field `why` first after the
>   envelope; that every other administrator is told of it is the
>   alert's, not this ledger's. The recovery key is access, never a
>   consent: it is the actor of no entry and signs none.
> - **Whether its actor may write an entry is asked of the register**,
>   the one reader of who may sign
>   (`atomos_register::standing::Register::signatory`): an
>   administrator's key on its list, neither suspended nor removed, on a
>   day before it expires (Q-389), holding what its kind asks on the
>   whole project by the key that signed -- never by another key of
>   theirs that does. An administrator is named by the register's person.
> - **Every entry names the register's head it was judged against**, a
>   third field of the envelope, `register <size> <root>`, after `after`:
>   a prefix of the project's register, ~~never older than the head the
>   entry before it named~~ (struck 2026-12-29, below: an older one is
>   judged at the newer head as well). The entry's actor is judged by the register
>   as it stood there, and by the register its day cannot have missed --
>   its first acts, each logged two days or more before the entry's day,
>   up to the first logged later, though one after it reads an older day
>   by a clock that ran slow -- where that is further: so a later act of the register (a key removed, rights
>   lowered, a person admitted) neither voids an earlier entry nor makes
>   one hold that did not, a key removed or lowered signs nothing from the
>   second day after whatever older head its entry names, and a register
>   that lags by no more than a day voids nothing (0379 item 8: staleness
>   is no verdict). The day between is the clocks': a writer dates an
>   entry up to tomorrow by its own clock, and an act another clock logs
>   later that day must never reach back to void an entry appended before
>   it. A replica's writer appends only an entry judged against the newest
>   head it holds. The day is its actor's word: until sync's countersigned
>   checkpoints bound it (roadmap M9.40), a key removed may still date an
>   entry before its removal on a ledger written elsewhere and received.
> - **The first line names the form alone**, `atomos-statement`, without
>   the number this record first wrote (Q-535, decided 2026-12-23: no
>   format number in a format of atomos's own before 1.0).
> - ~~**Two signed text forms stand until block 02-onestatement**~~ (one
>   since 2026-12-31, above): this
>   one, and the register's act (0379), whose lines and namespace an act
>   keeps; the signature list, the digest framing and the engine's tree
>   are one in both. The register's acts and the update manifest move
>   onto this form in that block (the coordinator's ruling, 2026-12-27:
>   this one lands first, and 02-onestatement claims the move, named in
>   roadmap M9.39's Waits for); the brake's approval goes with every
>   approval between administrators (D-20261227-1912), and no kind is
>   made for it. The two bounds
>   become one there -- the act's 8 signatures and 64 KiB, the
>   statement's 65,535 bytes with no count of signatures. Until then each
>   reader is fuzzed on its own.
> - The statement form, the digest, the hash chain as the engine's tree,
>   the replica and its refusals stand as written; the replica verifies
>   against the register beside the project's file, and who administers
>   the project is the register's to say.
> - **The ledger's check is a part of `atomos journal verify`**, never a
>   verb of its own (the coordinator, 2026-12-27, coretech review r22
>   point 11: one verb of the one verdict of whether what was written was
>   changed, which the journal's verb already is on develop). It verifies
>   the whole ledger and says the register's head it was judged against;
>   its verdict joins the journal's, the highest exit winning (CLI-050):
>   0 where all holds, 3 where a part has none, a project that keeps no
>   ledger yet among them (decision 0075), and 4 where the ledger does not
>   hold -- an entry refused, the ledger put back or forked, a tile or
>   the checkpoint it verified last changed -- the exit of a signature or
>   seal that does not verify. An entry whose signatures do not verify, or
>   that carries a second, is refused whatever register head it names,
>   never left to wait. A register held here that
>   lags behind the ledger is said, never a verdict (0379 item 8): ~~the
>   entries before the first that names a head it does not hold yet are
>   verified, the rest wait until it does, and the command exits 3; a
>   replica's writer and a ledger received stop there too~~ (struck
>   2026-12-29, below: what waits is set aside, and nothing stops). A machine's
>   journal is a part only where one machine is named, by its file or
>   its name, so that a project's verdict is the same however many
>   machines it has.
>   `atomos ledger list` stays the ledger's one verb.

## Context

Q-491 made the project's own store the place of its history, and its
acts -- proposals, approvals, publications, the administrators, the
recovery key, the vault's writes, the device directory's acts, incidents,
erasure -- entries of a ledger (research `project-store.md` §6.3). Decision
0307 made every evidence path a log of one engine, its entries opaque bytes
whose schema is the consumer's. What the entries are was open, and so was
IR-15's question: six ledgers record "who signed what, when, chained", with
at least two signature schemes, and no row defined the one form they share.
Today an administrator's admission, a renewal, the recovery key's
statements, the update manifest and the brake's approval each write their
own lines, and three of them -- the manifest, the approval and, through
the administrators' list, the admissions -- already sign with the same
list of `signature <scheme>` blocks (`atomos_vault::administrator::Schemed`).

> *Amended 2026-12-27 (D-20261227-1912, above): the brake's approval and
> every other approval between administrators go; the update manifest and
> the register's act are the forms left to join this one.*

## Decision

**One statement form for every atomos ledger** (`atomos-statement`): text,
a line each, printable ASCII alone, in one way of writing:

```text
atomos-statement
namespace <ledger>/<kind>
<key> <value>
...
signature ed25519
-----BEGIN SSH SIGNATURE-----
...
-----END SSH SIGNATURE-----
```

- **Canonical bytes** are the first line, the namespace and the fields,
  each `key value` in the order its kind writes them; a field's key is
  a lower-case letter and then lower-case letters, digits and `-`, at most
  32 bytes, never `namespace` or `signature`; a
  value is printable ASCII with no space at either end, at most 1,024
  bytes. A statement is at most 65,535 bytes with its signatures: what one
  entry of a C2SP entry bundle holds.
- **A namespace per kind**: `<ledger>/<kind>` is the second line and the
  SSHSIG namespace every signature over the statement is made in, so that a
  signature for one kind is none for another, and none of `git`,
  `atomos-administrator` or `atomos-update` is one (those hold no `/`).
- **The signature list** is the update manifest's (decisions 0060, 0067):
  `signature <scheme>` and its armour, read by the one reader
  (`Schemed::read`). Ed25519 as OpenSSH signs is the one scheme today -- an
  administrator's key is an SSH key, which Q-410 keeps Ed25519 -- and the
  composite of Q-410 enters as a scheme more by its tag (roadmap M4.41),
  read as the others are. The first signature is the actor's, every one
  after it a co-signer's; a key that signs twice is refused, as one pair of
  eyes is not two.
- **A statement's name** is a digest, `sha512:` and the SHA-512 of its
  canonical bytes framed under the domain `atomos-statement`
  (`atomos_cryptography::digest::framed_sha512`, the framing of `framed`):
  the standard's digest for the names of signed records, over the
  statement alone, so that a co-signature added names the same act. A body
  a statement points at -- a person's encrypted record, a tree, a plan -- is
  named the same way under its own domain.

  > *Amended 2026-12-27 (D-20261227-1912, above): the form keeps its
  > list, for a ledger whose kind asks a further signer; an entry of the
  > project ledger carries one signature, its actor's, and a second is
  > refused.*
- **The hash chain IR-15 asked for is the engine's tree** (decision 0307):
  a statement is an entry, and every checkpoint commits to every entry
  before it, with inclusion and consistency proofs a chain cannot give.

**The project ledger** (`atomos-project-ledger`) is a log of the engine
whose entries are statements of the ledger `atomos-project`. **Every entry
carries an envelope** first: `day`, the day its signers signed on, each
key held to the days it signs on (decision 0060), and no earlier than the
day of the entry before it -- so that no day written back lets a key sign
past its days or ages an administrator added lately; and `after <size>
<root>`, the checkpoint its actor saw, which must be a prefix of the ledger
at or below the entry's position. So an entry made on one ledger is none of
another, one made on a fork is refused where the fork shows, and an
approval proves what its approver saw.

> *Amended 2026-12-27 (above): the `admin.*`, `recovery.*` and
> `directory.*` rows and the amendment of 0097's table on the first
> recovery key are struck; a directory act and the recovery key are the
> register's (0379). And by D-20261227-1912 (above): the `approval` and
> `incident.acknowledgement` rows and the Consent column are struck --
> every kind is its actor's alone, `publish` and `erase` an owner's,
> `incident.close` an owner's with a sentence why; an approval's `after`
> proves nothing any more, as there is none -- and so is the paragraph
> after the table: four eyes ended by D-20261227-1912, struck below.*

**The kinds are a closed catalogue**, each with who may sign it as its
actor and the consent of decision 0097's table its class wants:

| Kind | Actor | Consent |
| --- | --- | --- |
| `version` | an owner (`full`); `parent`, `tree` and `message`, as research §6.3 lists them | counted |
| `approval` | an owner other than the version's author, after the version | counted |
| `publish` | an owner, onto the version published last | ~~four eyes: the publisher, the approvals' approvers and the recovery key -- a co-signature on the publication counts for nothing~~ *(struck: four eyes ended by D-20261227-1912)* |
| `admin.admit` | an owner, or the recovery key alone; the first entry its first owner, by the key admitted | ~~the recovery key where one owner is, four eyes where several are~~ *(struck: four eyes ended by D-20261227-1912)* |
| `admin.renew` | the named administrator's key before, on a day it renews on | counted |
| `admin.remove` | an owner, or the named administrator themselves; never the one who vouched for the current recovery key | ~~four eyes; a response where one leaves who founded nothing, admitted nobody and signed nothing of the recovery key (decision 0096)~~ *(struck: four eyes ended by D-20261227-1912)* |
| `admin.grant` | an owner | ~~as `admin.admit` where it makes an owner, four eyes otherwise~~ *(struck: four eyes ended by D-20261227-1912)* |
| `recovery.key` | an owner, or the recovery key | counted for the first; as `admin.admit` for a replacement |
| `recovery.acknowledgement` | an owner independent of the use | counted |
| `vault.write` | an owner | counted |
| `directory.admission`, `.name`, `.network` | `enrol` on the project | ~~four eyes~~ *(struck: four eyes ended by D-20261227-1912)* |
| `directory.revocation` | `lock` on the project | ~~four eyes~~ *(struck: four eyes ended by D-20261227-1912)* |
| `incident.open`, `.record`, `.acknowledgement` | any administrator | counted |
| `incident.close` | any administrator | ~~four eyes~~ *(struck: four eyes ended by D-20261227-1912)* |
| `lock.raise` | the Management Server's key | refused: the ledger holds no such key yet |
| `erase` | an owner | ~~four eyes~~ *(struck: four eyes ended by D-20261227-1912)* |

*Struck 2026-12-27: four eyes ended by D-20261227-1912 -- the paragraph
that asked decision 0097's consent of each kind through its one function
(`Approvers::consent`), a competent co-signer and a publication's eyes --
and, with the `recovery.*` kinds, which are the register's (0379), its
amendment of decision 0097's table on the first recovery key.* The fields
of `version` and `publish` are typed here, so far as verification needs
them -- the envelopes the brief named and the bodies M9.16 (the proposal)
and M9.38 (the tree) define the rest of; `vault.write` is typed by roadmap
M9.43, `incident.*` by M4.42, `lock.raise` by M9.40 and `erase` by M9.44,
and until then read as the form's fields under this catalogue's actor.

> *Amended 2026-12-27 (above): a pure function of the ledger and of the
> admission register at the head each entry names; the parties of the
> project are the register's, and an admission's, a renewal's and an
> acknowledgement's rules go with their kinds; by D-20261227-1912, one
> signature, the actor's, and neither consent nor an approval's rule.*

**Verification is a pure function of the ledger.** The entry at position
*n* holds when it is a statement of the form written in its one way --
`atomos_statement::read` takes the statement's lines and its signatures
only as `Signed::bytes` writes them, so that a ledger keeps one entry for
one statement -- of a
kind of the catalogue, appended once; its `after` is a prefix of the
ledger at or below *n*; every signature holds and is by a party of the
project at *n* -- an administrator by their key now, or the recovery key
-- on a day that key signs on; its actor holds what its kind asks at *n*;
its consent is given at *n*; and what its kind asks of the ledger holds:
an admission's key new to the project, made on no day to come and good for
a year at most; a renewal by the key before, no earlier than it; an
approval by another than the version's author after the version; a
publication onto the version published last whose approvals name its
version and plan; an acknowledgement of a use of the recovery key by an
owner admitted before it and through no use nobody independent
acknowledged -- an admission the recovery key co-signed is a use the one
admitted came through, as one it signed alone is. Independence is by
admission, as decision 0060 has it: the owner who acted in a use, the
recovery key co-signing, is not thereby dependent on it. Nothing after an entry is read to judge it, so appending
never changes an earlier verdict.

> *Amended 2026-12-27 (above): struck whole -- the rights at a position
> are the register's at the head an entry names, never a fold of the
> ledger.*

**The rights at a position are the fold of the entries before it.** An
admission made by an owner stands when that owner is removed later, and
nothing a removed administrator signs after their removal holds. **Where
it amends decision 0060**, the ledger keeps 0060's two rules on removal
as they are: an acknowledgement is withdrawn with its signer -- the fold
reads every use a removed owner acknowledged as waiting again, for the
verdicts after the removal only, so that appending never changes an
earlier one -- and the administrator who vouched for the current recovery
key is removed only once the key is replaced, as they may hold its paper. The ledger
records every entry the recovery key signs as a use of it, by
construction. So the statements that made up for a list without order --
the remover re-signing every admission of the one removed, the use and the
rotation's digest of the uses -- are not needed in the ledger.

**Every replica verifies every entry it takes, and refuses a rollback and
a fork.** The replica lies beside the project's file, its name the file's
with the ending `store` (`atomos.project.store` beside
`atomos.project.yaml`), never under `.atomos/`: `ledger/`, the log's store;
~~`ledger.trust`, the log's origin and the keys whose checkpoints it takes;
`ledger.verified`, the last checkpoint it verified~~ (struck 2026-12-29:
the project's vault keeps both, below). Opened, it verifies the
whole ledger; appended to, the entry at its position before it is written;
shown another's ledger, the consistency of its head with its own and every
entry beyond. A ledger shorter than the checkpoint verified last is refused
as put back; one that does not extend it -- two appends after one
checkpoint -- as a fork.

> *Amended 2026-12-29 (the coordinator's rulings on the findings of two
> security reads): what a replica is held to is the project's vault's,
> never its own directory's, which whoever rewrites it would rewrite with
> it. `ledger.trust` and `ledger.verified` are gone, not kept as a second
> source: the vault keeps, beside the register's seeds, `ledger_checkpoint`,
> the seed of the ledger's checkpoint key; `ledger_checkpoint_origin`, the
> log's origin `atomos-project/<name>` the key is made under, kept there
> rather than read from the project's file, which anyone who commits
> writes; and `ledger_checkpoint_held`, the highest checkpoint its writer
> kept, which a rollback and a fork are refused against. The vault's
> commands refuse to change any of them, as they refuse the register's. A
> replica whose head another key signed, or of another log, is refused
> with what differs. That a ledger was begun is the vault's
> `ledger_checkpoint`, as D-20261225-0413-3 rules the register's: its
> replica or its log not there after that is a ledger lost, refused, and a
> tile of it gone is a ledger that does not hold (exit 4); a project whose
> vault keeps none never began one.*
>
> *Only `atomos journal verify` holds a replica to that trust. It opens the
> vault where the project keeps one, asking the passphrase once and never
> a second time, as holding a replica to its trust needs the vault opened,
> and reads whether a ledger was begun from the
> vault it opened, whose seal a name edited out breaks, refused. With no
> terminal, no `--yes` and no key open it waits on nobody: it verifies what
> can be without the key -- the log as the tree its head names, every
> entry, the register -- says that this is not held to the vault's trust,
> and exits 3. `atomos ledger list` shows and does not judge that trust: it
> never asks, checks what it can without the key, says in one line that
> what it read is not held to the vault's trust and that `atomos journal
> verify` holds it, and where the names a vault keeps in the clear keep no
> seed and no replica is there, says it cannot tell a ledger never begun
> from a name taken out, naming `atomos journal verify`.*
>
> *No entry stops the judging or the writer (option B): an entry that
> names a register head beyond the register held here -- one whose signer
> the register here knows and allows waits for a register that lags; any
> other is "not judged: who signed it is unknown here" -- or that depends
> on one such, a version or a publication, or that would be refused once
> one such holds -- a publication after a publication set aside, an entry
> dated before one, a copy of one -- is set aside where it stands (the
> writer appends none such, naming the entry it waits on, who signed it,
> its day and the register head that settles it; and one whose signer is
> unknown here, dated more than a day after today here, is refused for its
> day, never set aside -- the coordinator, 2026-12-30):
> named and counted, never counted as holding, never called forged, its
> effects not taken, and the entries after it judged on. At that head,
> once the register here holds it, a signer still unknown is refused. A
> replica's writer opens and appends past it, and a ledger received is
> taken with it set aside. `atomos journal verify` and `atomos ledger
> list` name what is set aside and exit 3 for it. No bound on the size an
> entry names is drawn from the velocity brake, which lets a `full`
> administrator acting alone past every limit (D-20261224-1452), and whose
> limits the register does not log. So that a register put back from a
> backup stops nothing, the register head an entry names may be older than
> one an entry before it named: its actor is then judged at that newer
> head as well, and the register an entry is judged against still never
> goes back. A register restored from a backup, a clock behind or ahead,
> and a brake limit raised and lowered again stop nothing.*
>
> *Amended 2026-12-31 (the coordinator's rulings D-20261231-0250, on
> findings foldtrainp-0r-8 and foldtrainp-0r-6, and D-20261231-1241, on
> finding assurance-r17-3; block ledgerjudged): "not judged: who signed it
> is unknown here" above is said of a key the register held here does not
> hold, and no longer of every signer it does not allow. Three rules stand
> beside it. **One day bounds every entry:** one dated more than a day
> after today at its reader is refused for its day, whoever signed it and
> whatever register head it names -- a known signer's at a head held here
> too -- and judged again on a later day, on its own day as any other.
> **A removed or expired signer is refused at once:** where the entry names
> a head beyond the register held here and the register held here holds
> its key as removed (the old key of a renewal among them) or as expired on
> the entry's day -- an expiry judged before a suspension -- it is refused
> with that reason, never set aside, as a removal and an expiry are final.
> **A known signer without the right, or suspended, waits:** one the
> register held here knows, but without the right its kind asks there (the
> recovery key among them) or suspended there, waits for the head its entry
> names, as a scope, a recovery or a release act may come between, in
> words of its own -- "known, but without the right at the head held
> here", "known, but suspended at the head held here" -- and is judged at
> that head once the register here holds it. And an entry's own faults
> come before any wait (finding foldtrainp-0r-9): its form, day, signature
> and signer; at a head the register here holds, that head's root and its
> signer's right there; and at a head beyond it, a signer removed or
> expired there, or a kind no administrator signs, are judged before it
> waits for an entry set aside, which can change none of them.*
>
> *Amended 2026-12-31 (D-20261231-1241; finding assurance-r17-3): a clock
> behind or ahead is met so. **The writer gives the day** an entry is
> signed with: the later of today by its clock and the latest day the
> ledger holds, which is never past its tomorrow -- said once, in the
> writer, for every caller -- so an administrator whose clock is behind
> another's by no more than a day is never refused for dating before the
> entry before. **A clock more than a day ahead is refused where the entry
> is read:** the entry it dated is refused at every other reader until its
> day, and a ledger received with it is not taken, the replica there going
> on. That is the price of the rule: an honest entry made by a computer
> whose clock ran ahead counts for nothing at the others until its day,
> and a ledger that holds it is refused until then at every reader, its
> own writer's once that clock is set right -- on one replica that every
> administrator writes, every reader with a true clock. What its writer
> does then, the ledger another replica holds taken in place of its own,
> is sync's (roadmap M9.40). The refusal for the day stays a refusal of
> the ledger that holds the entry, never an entry set aside to be judged
> on, which on its own day would refuse every entry appended after it
> (the coordinator, 2027-01-02, on the block's question: appends past it
> on one shared replica would change this record, and are not asked).*
>
> *What this leaves: the seed of the ledger's checkpoint key is one for
> the project, shared by every administrator the vault is encrypted to, and
> cannot be rotated yet: one removed who kept a copy of the vault can sign
> checkpoints every replica takes until its rotation is built (block
> keykinds). An entry its actor signs and the register judges: one removed
> signs an entry that holds only dated by the day after the removal, and
> only until an entry names a register head that holds the removal -- the
> day between, above.
> `atomos admin remove` names it, and the register's seeds, among what
> cannot be rotated yet.*

> *Amended 2026-12-27 (above): the whole ledger is verified by `atomos
> journal verify`, never `atomos ledger verify`.*

**The command line reads it**: `atomos ledger list`, every act in order,
and `atomos ledger verify`, the whole ledger verified and what it holds of
the project now -- the first commands of `-p/--project` (CLI-022); the noun
`ledger` joins the standard's list (research `project-store.md` §6.14).

## Alternatives

- **The form's bytes as JSON in RFC 8785's canonical form, or CBOR in
  RFC 8949's deterministic encoding.** A second encoding beside the lines
  every statement atomos signs is written in today, and a canonicaliser
  for each to fuzz; the lines keep the update manifest's and the
  approval's form, read by people and by one reader. Not taken.
- *Struck 2026-12-27: four eyes ended by D-20261227-1912 (above) -- no
  act takes a second person's approval, in an entry of its own or in its
  signature list.* ~~**Four eyes always as separate approval entries.** One
  mechanism, at the cost of acts that wait for a second entry before they
  hold -- an act pending, then in force, is a second state the fold must
  carry. Taken only for publishing, where the approval is a review with its
  own plan and position (§6.4); every other act carries its co-signatures
  in its own signature list, as the brake's approval does.~~
- **Leaving the kinds whose fields are other rows' out of the catalogue
  until those rows.** A ledger would then hold, or refuse, kinds nobody
  defined. A closed catalogue now gives every kind its signer and consent
  from its first entry (its signer alone, as amended above).
- **The Management Server's key admitted as a party now.** No row defines
  how the plane's key enters a project's ledger; inventing it here would
  decide M9.40's question. Refused until then.
- **The checkpoint signer a key of the vault, made here.** Who signs a
  replica's checkpoints without a plane is sync's (M9.40) and the
  statements' move's (M9.43): a replica takes any `Signer` of the engine,
  and trusts the keys written when it was made.

## Consequences

> *Amended 2026-12-27 (above): the administrators' statements and the
> directory's acts are the admission register's (0379), never entries of
> this ledger, and the approval list's place is the register's too; the
> property tests hold every verdict to a model of 0379's rule over a
> register, not to a fold. By D-20261227-1912 (above), the partition
> tests are over signers and kinds alone, no consent being asked; the
> property tests hold a signer's verdict to the model at its head and on
> its day, and every prefix of a ledger to verify alike -- no property
> reorders entries.*

- One reader and one verifier of statements for the approval list (M18.8,
  approvallist), the authority's log (21-ledger) and the Management
  Server's ledger; each defines its kinds in its own namespace.
- The update manifest and the brake's approval keep their own first lines
  and the same signature list; making them statements of this form is a
  later block's -- 02-onestatement, with the register's acts (amended
  2026-12-27, above).
- A replica's clock is its signers' word, as decision 0060's renewals'
  day is, held never to go back. The verifier stays a pure function of
  the ledger; this crate's writer, `Writer::append`, also refuses an entry
  dated after tomorrow by its machine's clock, so that no entry it appends
  dates every later one ahead. What is left until M9.40 is a writer that
  is not this one: a ledger built elsewhere and received, whose entries
  may be dated up to their keys' expiry. The cosigned checkpoints that
  bound it (research `project-store.md` §6.8) are M9.40's, with sync.
- Kani is not run on the verification predicate: every signature it
  checks goes through OpenSSL, which no harness reaches. The predicate
  is held by partition tests over signers, kinds and consents, by
  property tests -- the rights at every position against a reference fold
  of decision 0096's text, verdicts unchanged by appending and by
  reordering independent entries -- and by an entry OpenSSH signed.
