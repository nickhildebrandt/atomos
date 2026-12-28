---
type: explanation
area: security
---

# Journal integrity

Every atomos machine logs to its journal, and a machine with a pool keeps
that journal on the pool across restarts. After a break-in the journal is
the record of what happened, and an intruder who becomes root wants to
change that record. A journal is good evidence only where such a change is
seen afterwards: where it is **tamper-evident**.

**Caveat:** an atomos machine's journal is not tamper-evident today.
journald seals nothing, and atomos's own way of sealing the journal is
decided and not built yet. Until it is, whoever becomes root on a machine
can change or remove an entry of its journal without a trace. Every atomos
command says so of every machine that keeps its journal on a pool. This
page explains what tamper evidence means for a log, why journald's own
sealing is switched off, who reads the journal now, which copy of it an
intruder cannot reach, and what atomos's own sealer is to do.

## What tamper evidence means

A tamper-evident log does not stop root from changing it. It lets a
verifier find out afterwards that it was changed. The standard construction
is **forward integrity**, described by Mihir Bellare and Bennet Yee in 1997
and by Bruce Schneier and John Kelsey in 1999:

- The machine authenticates each part of the log with a key, then derives
  the next key from that one and forgets the old one. The step goes only
  forward: no one can work out an older key from a newer one.
- A verifier who holds the first key, or a public key that matches it, can
  check every part of the log afterwards.

An intruder who becomes root takes the key of the moment they arrive. They
can authenticate what they write from then on, but not an older part they
change, since its key is gone. So the construction proves that what was
written before the break-in was not changed after it. It does not prove
more than that:

- An intruder can still delete the log, or stop the logger. A missing part
  shows only to someone who expected it.
- An intruder can cut the log back to an earlier point. Only a record
  outside the log, such as a count of the entries kept elsewhere, shows
  the cut.
- The part written just before the break-in, still under the key the
  intruder took, is not protected.

## Why journald's sealing is off

journald has a construction of this kind, Forward Secure Sealing, built on
the seekable sequential key generator of Giorgia Marson and Bertram
Poettering (2013). atomos switched it on for every machine with a pool, and
verified the sealed files with a verifier of its own. On December 22, 2026,
it was switched off on every machine (`Seal=no`), for three reasons:

- **It failed on its own.** A file journald had sealed failed its own
  verification after journald was restarted in the same boot, and a clock
  set wrong or stepped back failed it too. Such a failure looks exactly
  like a change an intruder made, so a seal that fails by itself proves
  nothing either way.
- **It left the last entries open.** journald seals the entries of a time
  slot, an epoch, only when the epoch ends. An intruder who became root
  within an epoch could change what that epoch held.
- **Its verification key was a secret.** Whoever holds it can work out
  every sealing key, old ones too, so it could never stay on the machine.
  atomos kept it encrypted to the project's administrators: a secret held
  for every machine, which a sealer of atomos's own does not need.

Rather than show a seal that does not hold, atomos says that the journal
is not tamper-evident, and seals it itself once that is built.

## Who reads the journal

{{#diagram journal-integrity}}

On a machine with a pool, journald keeps the journal in files of the pool's
dataset `atomos-journal`, split by who wrote each entry (`SplitMode=uid`,
systemd's default):

- **The system's file**, `system.journal`, holds what services, the kernel
  and the system's own accounts write. Administrators, the members of the
  group `adm`, read it, and root.
- **Each person's file**, `user-<uid>.journal`, holds what that person's
  programs write. The person reads it, and administrators read it too.

So a person reads the entries of their own programs, and neither another
person's nor the system's. The running machine is checked for exactly that:
two persons and the system each write a line, and only the administrator
reads all three.

A machine without a pool keeps its journal in memory, in one file, which
administrators alone read. It loses the journal at every boot.

## Until atomos seals the journal

Every command says of each machine that keeps its journal on a pool that
the journal is not tamper-evident: the warning `unbuilt-journal-sealing`.
It is shown and never acknowledged, since there is nothing to choose.
Where the machine ships its journal, the warning names the copy the
project's receiver holds.

`atomos journal verify` reads the machine it is given, as `atomos build`
reads it, and says the same warning of it. Of a machine that keeps its
journal in memory, it says that the journal lasts one boot and is not
sealed, so nothing about it can be verified. Of the journal it has no
verdict either way: the command exits with 3, or with 4 where the
project's ledger does not hold. The same command verifies the project's
signed ledger ([The project ledger](the-project-ledger.md)), so that one
command answers whether what a project wrote was changed after.

What protects the evidence meanwhile is a copy the machine cannot reach.
A machine that ships its journal sends it to the project's receiver over
mutual TLS. What the receiver took before a break-in stays as it was, out
of the reach of whoever became root on the machine. What was still waiting
on the machine to be shipped is not protected: it reaches the receiver as
the intruder left it. Where a machine's own journal is in doubt, read the
receiver's copy first.

## What atomos's own sealer is to do

atomos's own sealer is a condition of release 1.0. It reads journald's
files with atomos's own reader and changes nothing in journald, which goes
on writing if the sealer stops, and a sealer that stops is itself an
alarm. It writes each seal as a checkpoint of atomos's one log engine,
signed by the machine's device key, so that the seals are checked with the
device's public key and no secret is kept for anybody. One command then
answers whether anything was tampered with, for the journal and for every
other log atomos keeps. Every case its predecessor's tests held a changed
journal to becomes a test of it.

## Related

- [Security model and hardening](security-model.md)
- [Trust and keys](trust-and-keys.md)
- [Expectations and claims](expectations-and-claims.md)
