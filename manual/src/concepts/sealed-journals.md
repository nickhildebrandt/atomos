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
for each minute in which something was written. Checking the seals of
ninety days of epochs takes under a second, and checking a file takes about
as long as hashing it.

systemd 255 corrected a weakness in how the seals were checked (IACR ePrint
2023/867). Debian 13 ships systemd 257, which has the correction.

## Where the keys go

{{#diagram sealed-journals}}

At the machine's first start, once its clock is trusted, a unit of atomos
runs `journalctl --setup-keys`. The verification key
goes through a pipe to `atomos-keyring escrow`. The keyring first moves the
sealing key into a place of its own, readable by root alone, where nothing
snapshots it or backs it up (see below), and leaves a link where journald
looks for it -- a link that leads to the key only while it is presented
(see the next section). Then it encrypts the verification key to every administrator
of the project and to the recovery key, in the same way the project's vault
is encrypted, writes the result -- the escrow -- next to the journal, and
wipes the key from memory. The key is never written to any disk in the
clear. Last, it says the escrow's SHA-256 on the machine's console.

### The seal begins once the clock is trusted

journald seals a file only if it can read the sealing key when it begins
that file, and two things systemd does decide when that may be:

- **At boot, journald holds the journal in memory** until the pool is
  ready, and then copies it there. The copy carries no seals. A file sealed
  before the copy would hold entries older than its first seal and fail its
  verification -- measured on Debian 13, at every boot.
- **journald opens again, at the next boot, the file it closed at the
  last.** A sealed file it opened again would carry a second seal of the
  same minute and fail its verification too.

So the key is presented to journald only from the moment the machine's time
service says it has set the clock (`time-sync.target`) until the machine
stops. The time service atomos ships today, chrony, says so through its own
unit for it, `chrony-wait`, which waits for chrony's first setting of the
clock -- three minutes at most. Then a unit of atomos links the key where
journald looks for it and has journald begin a new file, which journald
seals; before the machine stops, it takes the link away and has journald
begin a file again, without the seal. Every sealed file is one journald
began, and journald never opens one again. A clock that was wrong at boot
is put right before the first seal wherever the time service reaches a
server within that wait, so no seal is made with a wrong time.

The unit says each end in the sealed file itself: a line as the key is
presented, and another as it is about to be withdrawn, both sealed, and
both recorded by journald under the unit's own name, which no other
process can give a line.

Each boot therefore leaves one file with no seal: the end of the previous
boot, after the key was taken away, and the start of this one, until the
clock was trusted. Nothing proves those entries, and the check says so --
by file and by boot. It also holds the file against the sealed files around
it: entries of a boot that lie inside the stretch its sealed files cover
mean sealing paused in the middle of the boot, and a boot no sealed file
holds at all means nothing of it is proved -- its clock never trusted, or
its sealed files missing -- and the check says that the copy is
incomplete. Entries before the stretch stand only where the sealed files
hold the line that began the boot's sealing, and entries after it only
where they hold the line that ended it. Where that line is missing, so are
the sealed files that held it: somebody deleted them and wrote a file with
no seal in their place, or the copy left them out -- and the check fails
the copy.

The unit that presents the key is one of root's: journald begins a new file
only when root asks. It reaches journald's own socket and nothing else --
its view of `/run` holds that one socket and its own directory, and it has
no network.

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
  key and checks every file with atomos's verifier, the one the command
  below uses.
- **On a schedule, by the fleet's management server.** A regular check of
  every machine's journal belongs to fleet management, whose server would
  then be one of those the key is encrypted to. It is planned, not built.
- **From an administrator's computer, with `atomos journal verify`.** The
  command takes a copy of the journal's directory and the escrow's recorded
  SHA-256, and checks every file itself; the section below explains it.
- **In atomos's own tests.** The test that boots a machine with a pool
  starts it three times more, the clock ten minutes behind at the first and
  ten minutes ahead at the second. It takes the escrow's SHA-256 from the
  machine's console, opens the escrow with the test project's administrator
  key and checks every file: each sealed one to its end, and each boot's
  file with no seal intact. Then it
  changes, in a copy of a file, the last digit of one entry's time by a
  microsecond -- a change only the seal can notice, since the file's own
  checksums do not cover it -- and shows that the check fails at the seal;
  and it shows that a key of another pair fails every file. Then it
  copies the journal's directory off the machine and checks the copy with
  `atomos journal verify`, and a copy holding the changed file fails it.
  It restarts journald while it seals, and the check names the pause.
  It plays the intruder who deletes the sealed files: a copy without them,
  the files with no seal left in front of the file still written, fails.
  Last, it sets the clock ten minutes back while journald seals, and both
  `journalctl` and `atomos journal verify` fail the file written after.

`journalctl --verify` alone is not yet proof that a file is sealed: it also
passes a file that carries no seal at all, and one whose last entries came
after its last seal. So atomos holds each sealed file to two more things: it
is sealed up to its last object, and its header says it was sealed without
a gap from its first entry on (the flag `SEALED_CONTINUOUS`, which systemd's
correction of 2023 needs). A file with no seal at all is checked for what
it is -- intact, proved by nothing -- and held against the sealed files
around it, as the previous section says.

## Verifying a copy with atomos journal verify

{{#diagram journal-verification}}

`atomos journal verify` checks a copy of a machine's journal on an
administrator's computer:

```text
atomos journal verify office-gateway --from ./journal-copy \
    --escrow-sha256 SHA256:4dtW9a3eA2V61LwCvh+JM7s1i7mfTUxlmAW+Bxn5qeU
```

`--from` names a copy of the machine's journal directory,
`/var/log/journal/<machine-id>/`, with the escrow `verification-key.vault`
in it. `--escrow-sha256` is the SHA-256 the machine's console said at its
first start. The command holds the escrow to it, opens the escrow with your
administrator's key, and checks every file of the copy.

atomos checks each file itself, the way systemd 257's `journalctl --verify`
checks one, and runs no program for it (decision 0095). Nothing is
downloaded, nothing is kept, and the verification key never leaves the
atomos process.

### How a file is checked

The check has the same two halves as sealing.

**The key of every epoch.** The verification key `journalctl --setup-keys`
printed is a seed of 96 bits. From it, systemd's Forward Secure
Pseudo-Random Generator (FSPRG, from the 2013 paper by Marson and
Poettering on seekable sequential key generators) derives two primes,
each three more than a multiple of four, and their product `n`, a number
of 1536 bits. The state of the first epoch is a square modulo `n`; the
state of each next epoch is the one before it squared once more. Squaring
is easy, but going back -- taking a square root modulo `n` -- needs the two
primes, which only the seed gives. That is why a sealing key the intruder
finds gives them no earlier epoch's key, and why the verification key
gives every one: with the primes, atomos jumps straight to any epoch's
state, by the Chinese remainder theorem, instead of squaring its way there.
An epoch's HMAC key is SHA-256 of its state. atomos computes all of this
with OpenSSL, the one cryptography library it uses, as a port of systemd's
own code, and holds it bit for bit to what journald wrote. The primes and
every state are secrets: they stay on OpenSSL's constant-time paths, as an
RSA key does, and are wiped from memory when they are no longer needed.

**Every seal of the file.** A journal file is a header and a list of
objects: the field names, the data (`MESSAGE=...`), the entries that tie
data together with their time and sequence number, the arrays and hash
tables that index them -- and the seals, called tags. Each tag is an
HMAC-SHA-256, under the key of its epoch, over everything written since
the tag before: the first one over the header's fixed fields too. atomos
reads the file object by object, as systemd does, and checks:

- every object's own shape -- its size, its type, every offset in it
  inside the file -- before it reads a byte of it, since whoever was root on
  the machine could have written anything;
- the entries' sequence numbers and times, one after another, and that
  every entry lies inside the epoch of the tag that seals it;
- every tag's sequence number, its epoch following the one before, and its
  HMAC, computed again;
- the counts the header keeps, the main entry array -- every entry, in
  order -- and the data hash table, every data object found by its hash and
  linking back to its entries.

```text
 header | field | data | ... | tag 1 | entry | data | ... | tag n | entry | data
        '---------- HMAC under epoch e1 -------'                  |
                                                '-- under en --'  |
                                  sealed, proved up to tag n      '-- after it: said
                                                                      apart, proved by none
```

Every entry after the last seal of a file is said apart: no seal covers
it yet, so nothing proves it unchanged. journald seals what it wrote in an
epoch only as the epoch ends, so the file it still writes always ends in
such entries; a file it put away does too where it could not write its
final seal.

atomos is stricter than `journalctl` in a few places, and says so in its
decision record: a file that says it is sealed must hold a seal, a seal's
epoch must lie within the times a journal can hold, and the check takes
time in proportion to the file: no forged chain of links makes it walk the
same part twice, or without end. Its tests hold it to `journalctl` over
every file journald seals for them and over thousands of changes to them --
each also sealed again under the journal's key, so that the change reaches
the checks behind the seal -- each judged alike by both, down to the tag
at which a seal fails and the entries a pass covers.

**Caveat:** systemd 257 itself can write a sealed file that fails the check.
When journald is started again in the same `/run` -- a restart of the
service, not a reboot -- the first entry of its first new file can rewrite a
field of the header the first seal already covers. `journalctl --verify`
then fails that file, saying "Tag failed verification" although nobody
changed it, and so does atomos. A change an intruder made in the file's
first minute fails at the same seal, the same way: nothing in the file tells
the two apart. Treat such a failure as a change until something outside the
file -- the machine's own record of a journald restart at that time, the
same entries in another copy -- says otherwise. The files after it still
prove what they hold.

### Each file, strictly

Every file is verified, whatever its name and whatever its header says of
its state. A file passes only where all three hold:

- Its header says journald sealed it continuously from its first entry
  (`SEALED_CONTINUOUS`).
- Every seal holds, and every check of the preceding section passes.
- It is sealed up to its last entry: no entry follows its last seal.

Each file that passes is shown with the entries its seals cover: how many,
their first and last sequence numbers, and the times of the first and the
last. A file put away with no entry in it passes and is said to be empty:
there is nothing in it to prove.

A file put away whose seals all hold, but with entries after its last seal,
does not pass, and does not fail: it is shown as *not proved to its end*,
with what its seals do cover and the entries after them, and leaves the
verification *incomplete*. journald leaves a file so where its
final seal could not be written -- the file had reached its size limit, the
pool its floor of free space, or the machine stopped -- and an intruder who
cut seals away from the end of a file leaves one the same. The times say
which is likelier: entries a few seconds after the last seal of a file that
was full point to journald; a seal missing for hours does not.

### The file journald still writes

The file journald writes now -- `system.journal`, or `user-<uid>.journal`
for a user's journal -- is verified up to its last seal like any other, and
an entry it sealed that was changed fails it. Its entries after the last
seal are said apart and do not fail the command: journald seals them when
their minute ends, and when it puts the file away. The command lists the
file in its summary under *Still written*, with the entries proved and the
entries not yet. To prove those too, run `journalctl --rotate` on the
machine, which puts every file away, and copy the directory again.

Some of what a journal file holds changes while journald writes it: the
header's counts, the last entry it names, and the links from older objects
to newer ones. None of it is under a seal, and a copy taken while journald
appends catches it a step apart. For a file journald was still writing --
any file whose header does not say it was put away -- the command checks
every link up to the last object the header names, and every sealed entry
in the file's index, and leaves the rest of that bookkeeping out. A file
put away is held to all of it.

**Caveat:** a copy taken while journald writes can still catch an object
half written at the very end of the file, which fails the check although
nobody changed anything. Copy the journal after `journalctl --rotate`, or
from a snapshot of its dataset; a failure that comes back in a copy taken
so is a change.

A file's state and its name are outside its seal, and neither excuses a
seal: a file put away that an intruder renamed to `user-99999.journal` and
set to say it is still written is verified by its seals all the same, and
fails where they do.

**Caveat:** the name and state do decide one thing, how the entries after
the last seal count. Under a stream's own name, not put away, they are
said apart and leave the exit at 0. Under any other name they make the
verification *incomplete*, and the exit 3. Whoever was root on the machine
can rename a file and set its state, so an older file cut back to one of
its seals and renamed so passes with 0, its tail listed under *Still
written*. What it hides is what the newest file's tail leaves open anyway:
entries no seal covers yet. The summary shows it: a file under *Still
written* whose sealed entries end long before the newest of the copy is
the one to look at.

### What the command exits with

Every file comes to one of four conclusions, below from the best to the
worst, and the copy comes to that of its worst file: a file that failed
outweighs everything, and a file that could not be read outweighs one
not proved to its end, since nothing at all is known of it. A file that
fails does not stop the others being checked, and the summary counts each
outcome apart.

| Exit | Conclusion | Where |
| --- | --- | --- |
| 0 | Proved | Every file with a seal is sealed to its end, empty, or the file journald still writes, proved to its last seal, and every file with no seal lies at a boot's edge, beside the line that began or ended the boot's sealing. |
| 3 | Incomplete | No file failed and none was left unread, but a file journald no longer writes holds entries after its last seal -- its final seal missed, the machine stopped, a file journald set aside as `.journal~` -- a file with no seal holds entries inside the span a boot's sealed files cover, or of a boot no sealed file holds, where sealing paused, or no entry of the copy was proved at all. |
| 1 | Not read | A file could not be read, and nothing is said of it. |
| 4 | Failed | A file failed its verification, is not sealed continuously, or is no journal file -- or a file with no seal lies beside a boot's sealed files that hold no line beginning, or ending, the boot's sealing on its side, so the sealed files that held it are missing. |

*Incomplete* is never a pass and never a failure. Every seal of the file
holds, so what the seals cover is proved; the entries after the last seal
are proved neither way. Nothing in the file tells journald's missed final
seal from an intruder who cut seals away: the times beside the entries
point to the likelier, and the gaps in the sequence numbers (below) to what
is missing. A script that gathers verifications can therefore keep the
three apart -- 0 to file away, 3 to look at, 4 to act on.

The codes are the ones `atomos scan` gives for the same outcomes: 3 where
it holds no verdict, 4 where the subject is wrong, 1 where the command
could not do its work, and 2 for a command line it does not take.

The command reads each file only as the regular file it is -- never
through a link -- and never one larger than the 4 GiB journald's format
addresses: the copy is whatever whoever was root on the machine left in it.

## What sealing proves, and what it does not

Sealing proves that an entry sealed before was not changed after it was
sealed. It does not prove more than that:

- Root can still delete the journal, or stop journald so that nothing more is
  written. Sealing shows that a file is missing only if somebody expected it.
- Root can likewise cut a file back to one of its earlier seals and set its
  header to match: what is left passes, and the entries after that seal are
  gone without a trace in the file. `journalctl --verify` passes it too.
  Only what lies outside the file shows the cut. journald numbers the
  entries of all the files it writes in one sequence, and the command
  shows each file's first and last number; its summary names, under
  *Gaps*, every run of numbers between the first and the last of the copy
  that no file holds. A file cut back leaves one before the next file
  begins -- and so does a file journald's own vacuuming deleted to keep
  the journal within its size, or one left out of the copy. A gap says
  that entries are missing, not why. A cut of the newest file, after which
  journald wrote nothing more, leaves no gap at all.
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
- What a boot writes before its clock is trusted, and after its key is
  taken away as it stops, is in a file with no seal. An intruder who takes
  the key away near the end of a boot leaves a file that reads like that
  boot's stop: the unit says the end as it withdraws the key, whoever
  stops it.
- An intruder who deletes the sealed files of a boot from its start up to
  a pause the boot already has -- journald restarted in the middle of it --
  is not caught by the lines: the sealed file after the pause holds a start
  line of its own. The pause still leaves the copy incomplete. Numbering
  the lines, so that a missing one is counted, would close this; it is not
  built.
- The trusted clock is only as good as the wait for it. A machine whose
  time service reaches no server within its three minutes seals from the
  clock it has. And the seal rests on the time service never stepping the
  clock back once it has set it: a clock stepped back after the seal began
  makes journald write entries older than its newest seal, and that file
  fails its verification -- caught, not accepted, but a failure all the
  same. atomos's own time service is to slew only after its first setting
  of the clock; chrony, as shipped today, may still step in its second or
  third update.
- A machine stopped without stopping its services (`systemctl reboot
  --force`) leaves its sealed file closed but never put away. journald
  cannot open it again without the key, so it keeps the boot in memory
  until the key is presented, then writes it there -- nothing is lost --
  and that file fails its verification where journald sealed one minute a
  second time. A power loss leaves the file unfinished, and journald sets
  it aside unopened.
- systemd writes a file's last seal when it puts the file away, and again
  when it closes it. The second fails once the file is put away, but
  succeeds -- two seals of one minute -- if journald closes the file before
  it has finished putting it away: when journald stops, puts away another
  file or opens a new one at that moment. atomos has journald write
  everything to disk after it puts away the sealed file as the machine
  stops, before journald itself may stop, which closed that window in
  every test; a file journald puts away of its own accord, when it grows
  too large, is not covered.
- A sealed machine keeps one journal for everybody. journald would keep a
  file for each person who logs in and seal it with the same running key
  as the machine's file; while the person's file sits idle, the machine's
  steps the key forward, and the person's next seal no longer matches --
  measured on Debian 13, such a file fails its verification. So no such
  file is kept, and a person who is not an administrator cannot read even
  their own entries on a sealed machine; root and the administrators read
  the journal.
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
