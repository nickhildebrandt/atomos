---
type: explanation
area: security
---

# The project ledger

A project's history is a series of acts: a version proposed and
published, a write of the vault, an incident opened and closed, a body
erased. Each act is signed by the one administrator who made it. What a
signature cannot say on its own is whether its signer had the right to
make that act at that moment, and whether anyone has removed an act since
or put two different histories in front of two readers. The project ledger
answers both. It keeps every act as an entry of an append-only log
(decision 0307), and it judges each entry by the entries before it and by
the project's admission register, so that anyone holding a copy of both
reaches the same verdict. This page explains what an entry is, how it is
judged, what a replica refuses and how you read it.

**What is in which.** The **admission register** (decision 0379) holds
every decision on who and what belongs to the project: an administrator's
key granted, renewed, given other rights, suspended or removed, the
recovery key named, and every device admitted, locked, revoked or wiped.
It alone says who may sign anything. The **project ledger** holds what the
administrators decide about the project itself: versions and
publications, the vault's writes, incidents, the lock list and erasures.
It keeps no list of administrators of its own. Each of its entries names
the register's head its actor was judged against, so a later change in
the register, a key removed or rights lowered, neither voids an entry
signed before it nor makes an entry hold that did not.

The project ledger is built as a library and its two reading commands
(decision 0349). Writing the versions and publications as entries comes
with publishing for teams (roadmap M9.16), the vault's writes with the
project's store (roadmap M9.43), and sync between replicas with the
Management Server (roadmap M9.40). Until then a project keeps no replica,
and `atomos ledger` says so.

## An entry is a statement

Every entry is a **statement**, the one signed form for every atomos ledger:
a line each, printable ASCII alone, written one way.

```text
atomos-statement
namespace atomos-project/incident.open
day 2026-12-24
after 0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
register 3 6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b
subject an incident signed by OpenSSH
signature ed25519
-----BEGIN SSH SIGNATURE-----
...
-----END SSH SIGNATURE-----
```

- The **canonical bytes** are the first line, the namespace and the fields,
  in the order the entry's kind writes them. Every signature is made over
  these bytes and nothing else.
- The **namespace** is the ledger and the entry's kind, and it is also the
  namespace each signature is made in. A signature for one kind is no
  signature for another, nor for a Git commit, an update or an act of the
  register.
- The **signatures** are the same list the update manifest carries: a
  `signature ed25519` line and an OpenSSH signature, made with `ssh-keygen
  -Y sign` or by `atomos` itself. An entry of the project ledger carries
  one, its actor's: no act needs a second administrator's approval, so an
  entry with a second signature is refused.
- An entry's **name** is `sha512:` and a digest of its canonical bytes:
  the same act, whoever signs it, has the same name.

Every entry also says **when**, **after what** and **judged against
what**: `day` is the day its actor signed on; `after` is the size and
root of the ledger its actor saw; `register` is the size and root of the
admission register its actor was judged against. An entry made on one
ledger is therefore none of another, and every reader judges the actor by
the same register. No personal data is in an entry: the signatures name keys, and
the register names each key's holder by an opaque id.

## The kinds and who may sign them

The kinds are one closed catalogue. Each says who may sign it as its
actor, and that one signs it alone: whoever holds the right an act asks
makes it, under their own signature, and nobody approves it after them.

| Kind | Actor |
| --- | --- |
| `version` | an owner |
| `publish` | an owner, onto the version published last |
| `vault.write` | an owner |
| `incident.open`, `incident.record` | any administrator |
| `incident.close` | any owner, the one it concerns included, with a sentence why |
| `lock.raise` | the Management Server: refused until the server's key has a place in the ledger |
| `erase` | an owner |

An **owner** is an administrator with the right `full` on the register
(see [Administrators and their rights](administrators-and-rights.md)). A
right held on chosen machines or sites signs no entry, as every kind acts
on the whole project, and it holds it by the key that signed: another key
of the same person that holds more counts for nothing. The recovery key
is how you get back in, never a consent: it signs no entry.

Acting alone does not mean acting unseen. Every entry is signed and kept
where it cannot be taken back, and closing an incident is to end its
reminder, never the news of it: every other administrator is to be told
who closed it and why, with the incidents' alerts (roadmap M4.42).

## How an entry is judged

{{#diagram the-project-ledger}}

The entry at a position holds when all of this is true at that position:

- It is a statement of the form, written its one way, of a kind of the
  catalogue, and no copy of it stands earlier in the ledger.
- Its day is no earlier than the day of the entry before it.
- Its `after` names the ledger as it stood at or before that position.
- Its `register` names the project's admission register as it stood at
  some size. Where that is older than the head an entry before it named,
  its actor is judged at that newer head as well, so the register an entry
  is judged against never goes back, and an entry written against a
  register put back from a backup is not refused for that alone.
- It carries one signature, its actor's, and it holds; the register at
  that head lists the key as an administrator's, neither suspended nor
  removed, on a day before the key expires.
- Its actor holds what its kind asks there.
- The same holds of the register as its day cannot have missed it: its
  first acts, each logged two days or more before the entry's day, up to
  the first logged later, even where an act after that one carries an
  older day by a clock that ran slow. A key
  the register removed or lowered signs nothing from the second day after,
  whatever older head its entry names. The day between belongs to the
  clocks: an entry is dated up to tomorrow where it is written, and an act
  logged later that day never reaches back to void it.
- What its kind asks of the ledger holds: a version after a version the
  ledger holds; a publication of such a version onto the version
  published last.

Nothing after an entry is read to judge it, so appending never changes an
earlier verdict, and two people with the same ledger and register reach
the same one.

## The replica

A **replica** is a copy of the ledger kept on disk. It lies beside the
project's file, named like it with the ending `store`: beside
`atomos.project.yaml` it is `atomos.project.store`, never under `.atomos/`,
which holds what a build can make again. It holds one thing: `ledger/`,
the log's tiles and its head, a signed checkpoint.

Nothing in the replica's directory says what it is trusted by. Whoever can
rewrite the directory could rewrite that too, putting in a ledger of their
own key or an older copy. What a replica is held to is kept in the
project's vault, `atomos.project.vault`, beside the register's seeds:

- `ledger_checkpoint`, the seed of the key that signs the ledger's
  checkpoints;
- `ledger_checkpoint_origin`, the name of the ledger's log,
  `atomos-project/<name>`, which the key is made under and every
  checkpoint names: kept in the vault, not read from the project's file,
  which anyone who commits can change;
- `ledger_checkpoint_held`, the highest checkpoint of the ledger its
  writer kept.

So holding a replica to its trust opens the vault, with your administrator
key: `atomos journal verify` does it. A replica whose head another key
signed, or that is another log's, is refused, and the refusal names the
key that signed it and the one the vault trusts. The vault's commands
refuse to delete, rename or overwrite these entries, as they refuse the
register's.

This holds against whoever can rewrite the replica, not against whoever
can also rewrite the vault's file: an older vault put back together with
an older replica, both taken away, or a vault of their own made for the
administrators' public keys is not told apart, as for the register.

The seed of the checkpoint key is one for the whole project: every
administrator the vault is encrypted to can read it, and it cannot be
rotated yet. An administrator removed who kept a copy of the vault can
still sign checkpoints that every replica takes, until rotating the seed
is built. An entry is signed by its actor and judged against the
register: one they sign holds only if it is dated no later than the day
after their removal, and only until an entry names a register head that
holds the removal.
`atomos admin remove` lists the seed among what cannot be rotated yet.

A replica verifies every entry before it writes it, and the whole ledger
each time it is opened, against the register beside the project's file,
`atomos.project.register`. Its writer appends only an entry judged against
the newest register head it holds. Shown another copy, it proves that the
other copy extends the highest checkpoint held, then verifies every entry
beyond it. A copy shorter than that checkpoint is refused as **put back**;
one that does not extend it, such as two different appends after the same
checkpoint, is refused as a **fork**. Neither is taken, and the replica is
left as it was.

## Reading the ledger

Two commands read a replica and never write one:

- `atomos ledger list` shows every entry in order: its position, day, kind
  and digest, the register's head it was judged against, then its actor,
  by the register's id of the person. It takes
  `-p, --project <PATH>`. It shows and does not judge the replica's
  trust: it opens no vault and never asks for a passphrase. It checks what
  it can without the key -- the log, every entry, the register -- and ends
  with one line: `not held to the vault's trust; atomos journal verify does
  that`. It exits with 0, or with 3 where an entry is set aside, or where
  it cannot tell a ledger never begun from a name taken out of the vault.
- `atomos journal verify` verifies the whole ledger and says what it holds
  now: its checkpoint, the register's head its last entry was judged
  against beside the register held here, and the version published last.
  Who administers the project is the register's to say. It is the one
  command of whether what a project wrote was changed after: given one
  machine, by its file or its name, it says of that machine's journal
  too. It opens the vault where the project keeps one, asking the
  passphrase of your administrator key once. It exits
  with 0 where the ledger holds, with 4 where it does not -- an entry
  refused, a replica the vault's key did not sign, the ledger put back or
  forked, its stored bytes changed or a tile of it gone -- and with 3
  where something has no verdict yet.

With no terminal to ask on, no `--yes` and no key open, `atomos journal
verify` does not wait: it verifies what it can without the key, as
`atomos ledger list` does, says that the ledger is not held to the vault's
trust, and exits with 3.

**An entry set aside.** Where an entry names a register head beyond the
register held here, nothing is refused and nothing stops. An entry whose
signer the register here knows and allows waits for a register that lags;
one whose signer it does not know is `not judged: who signed it is
unknown here` -- an administrator admitted since, or a stranger. Either is
set aside where it stands: named, counted, never counted as holding and
never called forged, and the entries after it are judged on. An entry that
builds on one set aside, such as a publication of a version set aside,
waits with it, and so does one that would be refused once that one holds:
a publication after a publication set aside, an entry dated before one,
or a copy of one. The ledger's writer appends none such, saying which
entry it waits on, who signed it, its date and the register's head that
settles it, and goes on appending the rest. An entry whose signer is
unknown here, dated more than a day after today here, is refused for its
date rather than set aside: no writer dates an entry past its tomorrow. Both commands name
what is set aside, as runs of positions, and exit with 3 for it; fetch the
register's newest head, at which a signer still unknown is refused. No
bound on the size of the register an entry may name is drawn from the
velocity brake, which lets an owner past every limit.

A register restored from a backup, a machine whose clock ran behind or
ahead, and a brake limit raised and later lowered stop nothing: entries
written under them are judged as any other.

A register lost, its directory, verifier or log not there while the
project's vault keeps its seed (D-20261225-0413-3), judges nothing: both
commands refuse it as an error.

Without a project named, both read the project in the current directory.
[Commands](../reference/commands.md) lists their options.

A project whose vault keeps no `ledger_checkpoint` and that has no
replica never began a ledger, and the commands say so: its acts move into
it with roadmap M9.16 and M9.43. Once the vault keeps the seed, a ledger
was begun, and a replica or its log not there is a ledger **lost**: both
commands refuse it as an error until it is put back from the newest copy
the project keeps. A replica the vault keeps no seed for is trusted by
nothing, and refused as well. `atomos journal verify` reads whether a
ledger was begun from the vault it opened, whose seal breaks where a name
was edited out, and refuses a broken seal. `atomos ledger list` reads it
from the names a vault keeps in the clear; where those keep no seed and no
replica is there, it says it cannot tell a ledger never begun from a name
taken out, and that `atomos journal verify` can.

The admission register the entries are judged against is read the same
way. `atomos journal verify` reads it from the vault it opened, by the key
its seed makes, and refuses a register shorter than the highest checkpoint
of it the vault keeps -- one put back from before an administrator's
removal, whose entries would otherwise be set aside while the removed
person's were taken. `atomos ledger list` reads it by the names in the
clear and its own verifier; where those keep no register seed, it says it
cannot tell whether a register was begun, judges against the empty
register, which names nobody -- the entries set aside, exit 3 -- and names
`atomos journal verify`.

## What it does not do

- It does not decide who belongs to the project. Administrators, the
  recovery key and devices are the admission register's acts.
- It does not decide what an act may do on a machine. The velocity brake
  counts acts where they take effect; the ledger records which acts there
  are and who made them.
- It does not keep a replica's clock. An entry's day is its actor's word,
  held to the days their key signs on and never earlier than the entry
  before it. The replica's own writer refuses an entry dated after
  tomorrow by its machine's clock, but a ledger written elsewhere and
  received is held to nothing more until sync brings the countersigned
  checkpoints that bound it (roadmap M9.40): until then a key removed
  could still date an entry of such a ledger before its removal.
- It does not sign checkpoints for you. A replica takes the keys it was
  made with; which key signs a project's checkpoints comes with sync and
  the store (roadmap M9.40, M9.43).

## Related

- [Administrators and their rights](administrators-and-rights.md)
- [The velocity brake](the-velocity-brake.md)
- [Trust and keys](trust-and-keys.md)
- [Manage administrators and the recovery key](../guides/users/manage-administrators.md)
