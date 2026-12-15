---
type: explanation
area: security
---

# Sealed journals

Every machine that keeps its journal on a pool seals it. A sealed journal can
prove later that what it held was not changed after it was written. This
matters after a break-in: the journal is the record of what happened, and an
intruder who becomes root wants to change that record. This page explains the
idea behind sealing, what it proves and what it cannot prove, and why the key
that checks the seal lives with the administrators and never on the machine.

## How sealing works

journald, the part of systemd that keeps the journal, can seal it with
Forward Secure Sealing. Giorgia Marson and Bertram Poettering described the
idea in 2013. It uses two keys, made together:

- The **sealing key** stays on the machine. journald seals the entries of each
  time slot, called an epoch, with it. At the end of each epoch, journald
  derives the next sealing key from the current one and forgets the current
  one. The step only goes forward: nobody can work out an older sealing key
  from a newer one.
- The **verification key** checks the seals of every epoch. Whoever holds it
  can also work out every sealing key, old ones too.

So an intruder who becomes root takes the sealing key of the epoch they
arrive in. They can seal what they write from then on. They cannot seal
again an entry from an earlier epoch that they changed, because that epoch's
key is gone. `journalctl --verify` with the verification key then reports
the changed file.

An epoch lasts one minute on atomos, where systemd's own default is fifteen.
The entries an intruder can change without trace are those of the epoch they
arrive in, so a shorter epoch leaves less of the first minutes of an attack
open to change. journald writes an epoch's seal when the next entry comes
in a later epoch, or when it writes out what it holds; atomos has it do that
every minute too, where systemd's default is five, so that on a quiet
machine the last entries are sealed, and the sealing key stepped on, within
about two minutes rather than six. The cost is small: a seal of 64 bytes
for each minute in which something was written, and a check that takes
about two minutes for ninety days of a busy journal.

systemd 255 corrected a weakness in how the seals were checked (IACR ePrint
2023/867). Debian 13 ships systemd 257, which has the correction.

## Where the keys go

{{#diagram sealed-journals}}

At the machine's first start, before journald writes its first file to the
pool, a unit of atomos runs `journalctl --setup-keys`. The verification key
goes through a pipe to `atomos-keyring escrow`. The keyring first moves the
sealing key into a place of its own, readable by root alone, where nothing
snapshots it or backs it up (see below), and leaves a link where journald
looks for it. Then it encrypts the verification key to every administrator
of the project and to the recovery key, in the same way the project's vault
is encrypted, writes the result -- the escrow -- next to the journal, and
wipes the key from memory. The key is never written to any disk in the
clear. Last, it says the escrow's SHA-256 on the machine's console.

### The sealing key is kept where no copy is made

Every older state of the sealing key can be stepped forward to every later
epoch's key. A copy of it anywhere root can reach -- a snapshot on the pool,
a backup the machine can restore -- would give an intruder the key of that
copy's moment, and with it they could seal again everything written since.
So the sealing key lives in a ZFS dataset of its own, which atomos never
snapshots and never backs up, and the running machine is checked to have no
snapshot of it. ZFS has no setting that forbids a snapshot, so atomos keeps
the list of such datasets and holds every snapshot and backup it takes to
that list: the [backup](backups.md) snapshots, sends and restores only the
datasets its own list names, never recursively, and that list leaves the
sealing key's out. The running machine is also checked to grant no account
any power of ZFS's over the dataset, so nothing the backup runs could take
a snapshot of it. The journal's own dataset, which is backed up, holds only
a link.

Memory alone would be no better place: the key would be lost at every power
loss, and the machine would have to make a new key pair -- and a new escrow
-- at every start after one.

### The escrow's SHA-256 leaves the machine

The escrow is encrypted to public keys, which anyone on the machine can
read. So an intruder who becomes root could make a key pair of their own,
seal the whole journal again with it, and write an escrow of it that the
administrators open as readily as the real one. What tells the two apart is
the SHA-256 of the real escrow, said on the machine's console as it is
written, at the first start, before anyone could have broken in: the host
of a virtual machine keeps its console's log, and the person installing a
machine reads it. The check opens an escrow only where its SHA-256 is the
one recorded. A management server that takes the SHA-256 from every
machine as it enrols, and keeps it, is planned, not built.

The unit runs under the same hardening as every service atomos writes, with
one setting lifted: `journalctl` reads the identifier of the current boot from
`/proc/sys`, which that setting hides. The unit runs once, holds no network
connection, and can only read `/proc/sys`.

The verification key must not stay on the machine. Whoever holds it can work
out every sealing key, so an intruder who found it could seal again whatever
they changed, and sealing would prove nothing. For the same reason, atomos
never checks a journal with the verification key on the machine that wrote
it, not even on a schedule: the key would be on the machine every time the
check ran. The check runs off the machine, where an administrator opens the
escrow.

## Where the seal is checked

The check always runs where the administrators' keys are, never on the
machine:

- **The evidence of an incident.** The evidence an incident collects carries
  the journal's files and the escrow. The administrator who opens the
  evidence holds the escrow to its recorded SHA-256, opens it with their
  key and checks every file with `journalctl --verify`.
- **On a schedule, by the fleet's management server.** A regular check of
  every machine's journal belongs to fleet management, whose server would
  then be one of those the key is encrypted to. It is planned, not built.
- **In atomos's own tests.** The test that boots a machine with a pool
  takes the escrow's SHA-256 from the machine's console, opens the escrow
  with the test project's administrator key and checks every file. Then it
  changes, in a copy of a file, the last digit of one entry's time by a
  microsecond -- a change only the seal can notice, since the file's own
  checksums do not cover it -- and shows that the check fails at the seal;
  and it shows that a key of another pair fails every file.

`journalctl --verify` alone is not yet proof that a file is sealed: it also
passes a file that carries no seal at all, and one whose last entries came
after its last seal. So the check holds each file to two more things:
`journalctl` says it is sealed up to its last entry, and the file's header
says it was sealed without a gap from its first entry on (the flag
`SEALED_CONTINUOUS`, which systemd's correction of 2023 needs).

An `atomos journal verify` command, which would check a copy of a machine's
journal from an administrator's computer, is not built yet. It would have to
run `journalctl` there, and atomos runs no other program without a granted
exception. Writing the check into atomos itself is not an option either:
atomos never implements cryptography of its own.

## What sealing proves, and what it does not

Sealing proves that an entry sealed before was not changed after it was
sealed. It does not prove more than that:

- Root can still delete the journal, or stop journald so that nothing more is
  written. Sealing shows that a file is missing only if somebody expected it.
- The entries of the epoch in which an intruder became root are not
  protected, and neither is anything they write after that.
- The escrow next to the journal is only ciphertext, but an intruder can
  replace it with an escrow of a key pair of their own, then rewrite and seal
  the whole journal again. Only a record made before the break-in shows the
  replacement: the SHA-256 the console showed at the first start, and a
  backup of the journal's dataset taken before the break-in. The evidence
  an incident collects does not, since it is collected after. Where nobody
  kept the console's line, nothing does until the management server is
  built.
- ZFS writes every change to new blocks and frees the old ones without
  erasing them (copy-on-write). The blocks that held the sealing key of an
  earlier epoch stay on the disk until ZFS uses them again, and ZFS can also
  rewind a pool to one of its last few transaction groups -- moments a few
  seconds apart, kept for a few minutes. Both are encrypted with the
  dataset's key, but root on the running machine, who has that key loaded,
  could in principle read an older sealing key from them, of the last
  minutes rather than of days ago. Neither is a snapshot, and no setting of
  ZFS erases freed blocks; this is stated, not solved.
- A machine whose pool is made anew and whose journal is restored from a
  backup gets the escrow back, but not the sealing key, which no backup
  holds. It keeps its journal unsealed until the escrow is taken away and a
  new pair is made -- and the claim `journal:sealed` says so at every
  start.
- The journal is still on the machine. A copy sent off the machine as each
  line is written is stronger evidence, because an intruder never reaches it.

## Where it is not built yet

A machine seals its journal only where its image carries the keyring, which
comes with a vault that opens at boot, and only where its project has an
administrator to escrow the key to. Every other machine that keeps its
journal on a pool keeps it unsealed, and every command says so with the
warning `unbuilt-journal-sealing`. A machine without a pool keeps its journal
in memory, which is lost at every boot, and there is nothing to seal.

## Related

- [Security model and hardening](security-model.md)
- [Trust and keys](trust-and-keys.md)
- [Expectations and claims](expectations-and-claims.md)
