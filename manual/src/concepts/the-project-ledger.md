---
type: explanation
area: security
---

# The project ledger

A project's history is a series of acts: a version proposed, approved and
published, an administrator admitted, given a new key or removed, the
recovery key set. Each act is signed, and each signature says who made it.
What a signature cannot say on its own is whether its signer had the right
to make that act at that moment, and whether anyone has removed an act since
or put two different histories in front of two readers. The project ledger
answers both. It keeps every act as an entry of an append-only log
(decision 0307) and judges each entry by the entries before it alone, so that
anyone holding a copy reaches the same verdict. This page explains what an
entry is, how it is judged, what a replica refuses and how you read it.

The project ledger is built as a library and its two reading commands
(decision 0349). Writing the administrators' acts, the vault's writes and
the device directory's acts as entries comes with the project's store
(roadmap M9.43), and sync between replicas with the Management Server
(roadmap M9.40). Until then a project keeps no replica, and `atomos ledger`
says so.

## An entry is a statement

Every entry is a **statement**, the one signed form for every atomos ledger:
a line each, printable ASCII alone, written one way.

```text
atomos-statement 1
namespace atomos-project/admin.admit
day 2026-12-24
after 0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIhErS580S9wQIqNcfPAqQggMKTe9r+P/dMNyC/paLzV
created 2026-12-01
expires 2027-12-01
person sha512:...
external no
right full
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
  signature for another, nor for a Git commit or an update.
- The **signatures** are the same list the update manifest carries: a
  `signature ed25519` line and an OpenSSH signature, made with `ssh-keygen
  -Y sign` or by `atomos` itself. The first is the actor's, every one after
  it a co-signer's. A key that signs twice is refused: one pair of eyes is
  not two.
- An entry's **name** is `sha512:` and a digest of its canonical bytes, so
  that a co-signature added later names the same act.

Every entry also says **when** and **after what**: `day` is the day its
signers signed on, and `after` is the size and root of the ledger its actor
saw. An entry made on one ledger is therefore none of another, and an
approval proves what its approver had in front of them. No personal data
is in an entry: an administrator is named by the digest of the entry that
admitted them, and their name and mail are a body encrypted apart.

## The kinds and who may sign them

The kinds are one closed catalogue. Each says who may sign it as its actor
and which consent it wants, from the velocity brake's table (decision
0097):

| Kind | Actor | Consent |
| --- | --- | --- |
| `version` | an owner | counted |
| `approval` | an owner other than the version's author | counted |
| `publish` | an owner, onto the version published last | four eyes, through the approvals or the recovery key; a co-signature on the publication itself does not count |
| `admin.admit` | an owner, or the recovery key | the recovery key where one owner is, four eyes where several are |
| `admin.renew` | the administrator's key before | counted |
| `admin.remove` | an owner, or the administrator themselves, but never the one who vouched for the current recovery key | four eyes; a response where one leaves who founded nothing, admitted nobody and signed nothing of the recovery key |
| `admin.grant` | an owner | as `admin.admit` where it makes an owner, four eyes otherwise |
| `recovery.key` | an owner, or the recovery key | counted for the first, as `admin.admit` for a replacement |
| `recovery.acknowledgement` | an owner admitted before the use and through no use still waiting | counted |
| `vault.write` | an owner | counted |
| `directory.*` | an administrator with `enrol` or `lock` on the project | four eyes |
| `incident.*` | any administrator | counted; four eyes to close |
| `lock.raise` | the Management Server | refused until the server's key has an entry |
| `erase` | an owner | four eyes |

An **owner** is an administrator with the right `full` (see
[Administrators and their rights](administrators-and-rights.md)). A right
held on chosen machines or sites signs no entry, as every kind acts on the
whole project. **Four eyes** means two administrators who hold the right
the kind uses, one of whom is neither the actor nor someone the actor
admitted in the last day, or the recovery key alone. The administrator a
grant names never counts towards its eyes.

## How an entry is judged

{{#diagram the-project-ledger}}

The entry at a position holds when all of this is true at that position:

- It is a statement of the form, written its one way, of a kind of the
  catalogue, and no copy of it stands earlier in the ledger.
- Its day is no earlier than the day of the entry before it, so that a
  day written back cannot make an expired key sign.
- Its `after` names the ledger as it stood at or before that position.
- Every signature holds, and is by an administrator the ledger knows at
  that position, by their current key and on a day that key signs on, or by
  the recovery key.
- Its actor holds what its kind asks, and its consent is given.
- What its kind asks of the ledger holds: an admitted key new to the
  project and good for a year at most, a renewal by the key before, an
  approval after the version it approves, a publication onto the version
  published last.

The **rights at a position** are a fold of the `admin.*` and `recovery.*`
entries before it, by the rules of decision 0096. The first entry is the
founding owner admitting themselves, signed by the key admitted. An
admission an owner made stands when that owner is removed later; nothing a
removed administrator signs after their removal holds. Every entry the
recovery key signs, alone or as a co-signer, is a use of it. An owner
acknowledges a use when they were admitted before it, and when their
admission leads back through no use that waits for an acknowledgement.
An acknowledgement is withdrawn with the owner who signed it: once they
are removed, the use waits again. The owner who vouched for the current
recovery key may hold its paper, so they are removed only after the key
is replaced.

Nothing after an entry is read to judge it, so appending never changes an
earlier verdict, and two people with the same ledger reach the same one.

## The replica

A **replica** is a copy of the ledger kept on disk. It lies beside the
project's file, named like it with the ending `store`: beside
`atomos.project.yaml` it is `atomos.project.store`, never under `.atomos/`,
which holds what a build can make again. It holds three things:

- `ledger/`, the log's tiles and checkpoints;
- `ledger.trust`, the ledger's origin and the keys whose checkpoints it
  takes;
- `ledger.verified`, the last checkpoint it verified.

A replica verifies every entry before it writes it, and the whole ledger
each time it is opened. Shown another copy, it proves that the other copy
extends the checkpoint it verified last, then verifies every entry beyond
it. A copy shorter than that checkpoint is refused as **put back**; one
that does not extend it, such as two different appends after the same
checkpoint, is refused as a **fork**. Neither is taken, and the replica is
left as it was.

## Reading the ledger

Two commands read a replica and never write one:

- `atomos ledger list` shows every entry in order: its position, day, kind
  and digest, then who signed it, each administrator by the digest of
  the entry that admitted them.
- `atomos ledger verify` verifies the whole ledger and says what it holds
  now: the administrators, the owners among them, the recovery key and the
  version published last.

Both take `-p, --project <PATH>`; without it they read the project in the
current directory. [Commands](../reference/commands.md) lists their
options.

A project without a replica keeps no ledger yet: the administrators'
acts move into it with roadmap M9.43.

## What it does not do

- It does not decide what an act may do on a machine. The velocity brake
  counts acts where they take effect; the ledger records which acts there
  are and who made them.
- It does not keep a replica's clock. An entry's day is its signers' word,
  held to the days their keys sign on and never earlier than the entry
  before it. The replica's own writer refuses an entry dated after
  tomorrow by its machine's clock, but a ledger written elsewhere and
  received is held to nothing more until sync brings the countersigned
  checkpoints that bound it (roadmap M9.40).
- It does not sign checkpoints for you. A replica takes the keys it was
  made with; which key signs a project's checkpoints comes with sync and
  the store (roadmap M9.40, M9.43).

## Related

- [Administrators and their rights](administrators-and-rights.md)
- [The velocity brake](the-velocity-brake.md)
- [Trust and keys](trust-and-keys.md)
- [Manage administrators and the recovery key](../guides/users/manage-administrators.md)
