# 0250 -- Crash evidence: the firmware's store on every machine, read into the journal

**Date:** 2026-12-21 · **Status:** accepted 2026-12-22 by the coordinator,
on the review of block `pstore` (roadmap M7.49), with the hardware path
(decision 1) and the record's keepers (Consequences) written down; built ·
**Amends:**
[decision 0094](0094-one-state-model.md) (systemd-pstore's directory is no
named gap any more) · **Paragraphs:** §7, §11b, §12b

**Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): ERST
follows the hardware that has it, glossed no longer as "servers".

**Amended 2026-12-31** (morclear; roadmap M4.332, measurement
[0583](../measurements/0583-the-firmware-s-overwrite-of-memory-at-a-restart-and-a-power-on.md)):
the Memory Overwrite Request for which ramoops was set aside is a
variable the firmware keeps, the TCG's `MemoryOverwriteRequestControl`
(PC Client Platform Reset Attack Mitigation 1.2), not the TPM's.

What atomos sets: every kernel atomos builds or takes sets the request to
`0x01` at every start where the firmware keeps the variable
(`CONFIG_RESET_ATTACK_MITIGATION`): `ClearMemory`, with
`DisableAutoDetect` (bit 4) clear, which lets a firmware that detects an
orderly stop clear the request without overwriting memory (section 3.3).
So atomos-init writes `0x11` once at every start, before systemd, both
bits set, where the firmware keeps the variable and it is not `0x11`
already: the firmware then overwrites memory after every reset, an orderly
stop's included (the coordinator's ruling of 2026-12-31, 21:1x, on the
review of morclear, finding 1). The write is the product's own, through
the one writer of firmware variables, `atomos-uefi-variables`, which lifts
efivarfs's immutable flag on a variable the kernel does not know and lays
it again. A firmware that refuses it -- one whose request is locked --
keeps the kernel's `0x01`: atomos-init says so and the start goes on, and
the claim below fails. No variable is made where the firmware keeps none.

What atomos clears: nothing, at no stop, an orderly one's included.
**This departs from section 4.1.3**, which expects an operating system to
clear its secrets and then the request at an orderly stop (the
coordinator's ruling (B) of 2026-12-31, 21:1x, on the review of morclear,
decision 2, which the coordinator puts to the owner). Section 3.3,
informative, asks a system that does not clear it to offer the owner a
way out: atomos offers none. The reasons:

- A clear is safe only once memory is proven to hold no secret at the
  stop, and it does not: the pools' keys stay loaded, and `/run` (the SSH
  host key's opened copy, the system's credentials) and the root's
  writable layer are freed by no step before the reset.
- The overwrite asked for at every reset is the stronger protection: with
  `DisableAutoDetect` set, an orderly stop that leaves a secret in memory
  is overwritten too, a power key pressed at a locked machine included.
- Its cost is the firmware's time at a start. OVMF keeps the request and
  overwrites no memory for it (measurement 0583); what an overwrite adds
  to a real machine's start is measured nowhere.

No lock (section 4.2.3) is built. Every machine claims the request asked
as atomos writes it, `0x11` (`hardening:memory_overwrite_requested`; the
firmware's own question, `elsewhere`, on a firmware that keeps none).

**Amended 2026-12-27** (criticalkept; [measurement
0460](../measurements/0460-what-keeps-a-critical-line-through-a-panic.md)):
a line said at the critical level is not written to the pool "at once".
journald hands the sync it starts at such a line to a thread, and the next
line it writes cancels that sync if it comes before the thread's `fsync`:
on the pooled machine 1 to 8 of 100 lines followed at once in the same
stream and 0 to 1 of 100 followed 10 ms after (three runs), and every one
while journald's main thread ran at `SCHED_FIFO`. Decision 3 says what
the journal on the pool holds instead -- what journald synced -- and the
acceptance test proves it by `journalctl --sync`, which returns only once
every line said before it is on the disk.

## Context

The test laptop panicked on 2026-12-17 at 06:39:28Z, during a release run's
coverage stage, and nothing was learnt of why. Its firmware's variable store
held `efi_pstore`'s dump variables, which nobody could read, and its journal
was in memory: the boot that panicked said nothing that outlived it.

What a Linux machine has for this is `pstore`: as the kernel panics, it
hands the end of its log to one persistent backend, and at the next start
shows each record under `/sys/fs/pstore`, where `systemd-pstore` takes it.
Debian 13's kernel (6.12) builds four backends a PC can use: `efi_pstore`
(UEFI variables, a module), `ramoops` (memory kept over a reset, a module),
`erst` (ACPI's Error Record Serialization Table, built in) and `pstore_blk`
(a block device, a module). The kernel takes one: the first to register.
`systemd-pstore.service` loads `efi_pstore` (`modprobe@efi_pstore`) on its
way to `sysinit.target`; every atomos image enables it (Q-398). By default
it copies each record to `/var/lib/systemd/pstore` -- in memory on atomos,
the gap decision 0094 named -- and logs it into the journal, which is kept
only where the machine has a pool.

The row asked for "`efi_pstore`, or ramoops where the firmware has no
room", and to say how the choice is made per machine.

## Decision

1. **The firmware's UEFI variable store, through `efi_pstore`, on every
   machine.** Every atomos machine boots by UEFI (systemd-boot and a signed
   UKI), so every machine has a variable store; the kernel command line of
   every image names it as the one backend pstore takes,
   `pstore.backend=efi_pstore` (`atomos_config::expectations::CRASH_STORE`,
   written by `atomos_engine::deliver`), so that `erst`, built in, does
   not register first on a platform that has it. One store everywhere is one claim, one
   breaker, and the store a virtual machine under QEMU tests is the store
   the laptop writes to. The hardware path stays open: the per-hardware
   tuning (Q-340) may choose `erst` where a hardware profile names a
   platform with ERST. The engine sets `pstore.backend` per
   image; the profile then sets it per hardware, and the room claim
   follows the backend chosen (roadmap M7.52).
2. **`systemd-pstore` writes each record into the journal and keeps no
   copy** (`Storage=journal`), **and takes it out of the store**
   (`Unlink=yes`, its default, said): `/etc/systemd/pstore.conf.d/atomos.conf`,
   written by the `health` module. The journal is where the record is kept --
   on the pool every installed machine has, and shipped where the project
   ships it (decision 0122) -- and the store has room for the next panic.
   systemd-pstore's own directory is then kept nowhere by design
   (`state::REBUILT`): decision 0094's gap is closed.
3. **The boot before's journal on the pool** is what `journal` already
   keeps (Q-136, Q-287): a tenth of the pool at most 4 GiB, a reservation
   of its own. A line is on the pool once journald has synced it: at once
   where a program asks for it (`journalctl --sync`, which returns only
   then), and otherwise when journald next syncs. At a line said at the
   critical level or above (`CRIT`, `ALERT`, `EMERG`) journald starts a sync
   in a thread, which the next line it writes cancels if the thread has
   not yet begun its `fsync` (amended 2026-12-27, measurement 0460); what
   was not synced may be lost to a panic -- which is what the kernel's own
   record is for.
4. **Four claims on every machine** (`health:crash_store`,
   `health:crash_room`, `health:crash_records_read`,
   `health:crash_records_journalled`), and an acceptance test in QEMU that
   makes the kernel panic and reads the record back after the start it
   restarted into, its breaker the store taken from the kernel.

**How the choice is made per machine:** it is not a choice. Every machine
writes to its firmware's store; where that store has no room,
`health:crash_room` fails and says how much it has, which is what an
operator acts on. No machine atomos builds today is known to lack the room:
OVMF's store, the virtual machines', has some 240 KB free with the
project's Secure Boot keys enrolled (measured below). A store whose room is
used up by records erased but not yet reclaimed -- EDK II gives the room
back only when it collects its garbage -- shows as the same failed claim.

## Alternatives

- **ramoops where the firmware has no room** (the row's wording). Not
  chosen, for three reasons. *It cannot be chosen at build time*: whether a
  store has room is known only on the running machine, and ramoops needs
  its memory reserved on the kernel command line, which the UKI signs --
  so a choice at boot would need both backends ready and the one with
  last boot's record loaded first, then the other: two paths and a module
  unloaded at every start. *It does not survive a reset on the hardware it
  would be for*: Debian's kernel sets the TCG Memory Overwrite Request at
  every start where the firmware supports it
  (`CONFIG_RESET_ATTACK_MITIGATION=y`), and a firmware that sees it set
  clears memory before the next boot -- every atomos machine has a TPM
  (Q-343); ramoops' record is gone with it. *On a virtual machine, where
  memory does survive*, `reserve_mem` (6.12) places the region anew at
  each start and OVMF may use the top of low memory before the kernel
  does; and OVMF has room. ramoops stays the answer for a platform without
  a variable store, which atomos does not build for.
- **`erst` wherever the platform has it, `efi_pstore` elsewhere** -- the
  kernel's own order, taken by whichever registers first. Two stores
  chosen by chance rather than by the image, a breaker that cannot unload
  a built-in backend, and a path of hardware with ERST that QEMU does not test. `erst`
  is instead chosen by name, by a hardware profile, where one names a
  platform with ERST (decision 1, roadmap M7.52), which also revisits the
  store of the cloud images.
- **systemd-pstore's default, `Storage=external`.** The copy under
  `/var/lib/systemd/pstore` is in memory before the pool is mounted and
  lost at the next start; the journal gets the record either way.
- **`Unlink=no` on a machine without a pool**, so that the record waits
  in the store for a start whose journal is kept. A store left holding
  records takes no new one once it is near full (the kernel keeps 5 KiB of
  it free), and every start would log the same record again.
- **A crash kernel (kdump).** A second kernel in reserved memory, a dump
  of all memory to a disk: hundreds of megabytes reserved on every machine,
  a dump that may hold secrets, and a path to test of its own. The end of
  the log is what is needed to know why; kdump stays a tool for a developer
  who reproduces a panic.

## Consequences

- A panic's record is in the journal of the start after it, on every
  machine whose kernel got as far as loading `efi_pstore`, and kept for as
  long as the journal keeps it (`journal.keep`): every installed hardware
  machine has a pool (decision 0054), so its journal is persistent and the
  record survives. Journal shipping (roadmap M7.5, M7.48) is the second
  keeper, and the only one of a VM-set instance, whose journal is volatile
  by design. The test laptop's state without a pool is a test arrangement,
  not a product state; `Unlink=yes` stays. *(Amended 2026-12-31: the
  journal's period is the security evidence's class of
  [decision 0160](0160-three-retention-classes.md), the project's
  `retention.security_evidence`, not `journal.keep`, which decision 0100's
  amendment of 2026-12-23 removed with the machine's `journal` block.)*
- A panic before `modprobe@efi_pstore` runs -- in the initramfs, early in
  `sysinit.target` -- leaves no record.
- The attested report (roadmap M17.17, M17.19) reads a previous boot's
  panic from this start's journal (`SYSLOG_IDENTIFIER=systemd-pstore
  _UID=0`): nothing else needs to be kept for it. Not by its unit
  (`_SYSTEMD_UNIT=systemd-pstore.service`): journald learns a datagram's
  unit from its sender's `/proc`, and `systemd-pstore`, a oneshot early in
  the start, may have ended before journald reads its lines (decision 0256
  §1; the acceptance test found 0 of 16 parts by the unit on
  atomos-build23, 2026-12-26).
- Writing a few kilobytes to the firmware's store at a panic is a write to
  flash. A machine that panics in a loop writes them at each, and
  `Unlink=yes` erases them at each start; the store's wear is the firmware's
  to level, as for every variable.

## Measured

On a pooled machine under QEMU on atomos-build2 and atomos-build3 -- OVMF
built for Secure Boot (Debian's `OVMF_CODE_4M.secboot.fd`), swtpm, Debian
13's kernel 6.12 -- in the acceptance test
`crashed::a_kernel_that_panics_is_read_back_after_it_starts_again_and_not_once_pstore_is_off`,
2026-12-21, five runs, the last passing whole (916 s):

- **The store's room.** efivarfs' `statfs` reports the firmware's
  `QueryVariableInfo`: 243 664 bytes free of 262 044 at the first start,
  with the project's db certificate enrolled -- room for some twenty
  records of the size below. efivarfs says what the kernel lets be written:
  the firmware's figure less the 5 KiB it keeps free.
- **A record.** `sysrq`'s panic wrote 14 to 15 parts of 1 KiB each, compressed
  (`dump-type0-<part>-1-<time>-C`, `record_size` 1024, `kmsg_bytes` 10240,
  `deflate`): about 12 KB of the store -- its room fell by 17.7 KB over
  the start that read it, of which some 5.8 KB that start wrote of its own,
  as the start after, with no record, shows -- holding the panic's line and the
  test's line written to the kernel's log two seconds before. The machine
  started again by itself (`kernel.panic=10`); at that start
  `systemd-pstore` wrote the 15 parts into the journal, each an entry
  `MESSAGE=PStore dmesg-efi_pstore-…` with its text in `FILE`, and the
  journal on the pool held the boot before's line said at the critical
  level. A line said at the informational level two seconds before the
  panic was not there, in both panics of the passing run: what journald
  had not synced was lost, as its rule for `SyncIntervalSec=` says.
  The critical line was there most likely because the thread of its sync
  had begun its `fsync` before the next line came, which holds for most
  lines and not for all (amended 2026-12-27, measurement 0460).
- **Taken out of the store, though efivarfs still lists it.** After
  `systemd-pstore` unlinked the records, `efi_pstore` loaded again found
  no record in the store -- its erase had worked -- yet efivarfs, mounted
  before, still listed all 15 names: it lists what the store held as it was
  mounted, and does not see a variable the kernel erased since. Such a name
  reads as empty. This is the likely reading of the laptop's "dump
  variables, unreadable" of 2026-12-17: names of records already taken.
  `health:crash_records_read` therefore counts a part only where it reads
  whole, its four bytes of attributes and data.
- **The room is not given back at once.** EDK II reclaims an erased
  variable's room only when it next collects its store's garbage, not at
  runtime, nor at the start after: `QueryVariableInfo` counted the erased
  parts as used at the start that read them (225 972 bytes free) and at
  the next (220 188). `health:crash_room` asks that figure, which is what
  a panic's write can use.
- **Broken.** `rmmod efi_pstore` leaves pstore naming no backend
  (`/sys/module/pstore/parameters/backend` is `(null)`); a panic then
  writes nothing, and the next start reads no record.
