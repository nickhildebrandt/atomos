---
type: explanation
---

# A/B updates and boot counting

An update is the riskiest moment in a machine's life: a power cut halfway
through, a kernel that does not start on this hardware, or a service that
fails with the new version can leave a machine that no longer starts, often
far away from anyone who could repair it. A/B updates make an update
something a machine can survive on its own. The new version is written
beside the running one, never over it; the machine tries the new version a
limited number of times; and if it does not come up healthy, the machine
starts the old version again. This page explains the two slots, how a boot
loader counts the tries, how a system declares a start good, and what
this scheme does not protect against.

This page builds on [How a PC starts](how-a-pc-starts.md) and
[dm-verity](dm-verity.md).

## Updating in place, and why it fails

A conventional Linux system updates in place: the package manager replaces
files one by one, in the running system. Between the first file and the
last, the system is a mixture of two versions that nobody tested together.
A power cut in that window leaves it so. A new kernel that does not start
on this machine is found only at the next start, when the old kernel may
already be gone. And nothing goes back by itself: the old files are
overwritten.

## Two system slots

{{#diagram ab-updates-slots}}

An A/B system has two *system slots*: two partitions, each large enough for
a whole system, A and B. At any time one holds the running version and the
other is free, or holds the version before it.

1. The update writes the whole new version into the free slot. The running
   system is not touched, and the machine keeps serving while it writes.
2. Only when every byte is written and checked does the update add a boot
   entry for the new version, so that a write that stops halfway leaves a
   slot nothing starts.
3. At the next start, the boot loader tries the new version.
4. If it comes up healthy, it stays, and the other slot becomes the free
   one for the next update. If it does not, the boot loader starts the
   previous version, which is still there unchanged.

The idea is old and proven at scale. Chrome OS has updated this way since
its first release; Android adopted it in 2016 as *seamless updates*. It costs
disk space, a second copy of the system, and in return an update can no
longer leave a machine that does not start.

A/B updates go naturally with a read-only system checked by dm-verity: a
system that is never written in place has to be replaced whole anyway, and
the slot's verity tree is written with it, so the new version is checked
from its first read.

## Counting the tries

{{#diagram ab-updates-counting}}

A machine that restarts in a loop with a broken version helps nobody, so the
boot loader limits the tries. The UAPI Group's Boot Loader Specification
describes *automatic boot assessment* by a counter in the boot entry's
filename:

```text
example-2.4+3-0.efi   new: 3 tries left, 0 done
example-2.4+2-1.efi   one try made
example-2.4+0-3.efi   no tries left: bad
example-2.4.efi       no counter: good
```

The name ends with `+<left>-<done>`. When the boot loader chooses an entry
with a counter, it first renames it, one try fewer left and one more done,
and then starts it. Because the rename happens before the start, a start
that never comes back, a hang or a kernel panic, has still used up its try.
An entry with no tries left is *bad*: the boot loader sorts it after every
other entry, so the version before it starts in its place. An entry with no
counter in its name is *good* and is never counted again.

The counter lives in the filename of an entry on the EFI System Partition, so it
needs no firmware variable and no database, and any tool can read the state
of every version by listing a directory.

## Declaring a start good

Something on the running system has to decide that the start worked, and
take the counter off. In systemd, that is a target:

- `boot-complete.target` is reached when every check ordered before it has
  succeeded. A system adds the checks that matter to it: that no unit
  failed, that the network is up, that its main service answers.
- `systemd-bless-boot.service` runs once the target is reached and renames
  the entry, taking the counter off. The version is now good.
- A start that fails a check, or never reaches the target, leaves the
  counter as it is. Something then has to restart the machine, a watchdog,
  a timer or a failed unit set to restart it, so that the boot loader can
  count the next try.

What *healthy* means is the system's choice, and the hardest part of the
design. A check too lax keeps a version that boots but does not do its
work; a check too strict throws away a good version over a passing fault.

## Caveats

- **Good is what the checks say.** A version that passes its checks and
  then fails at its real job an hour later is kept. Boot assessment
  protects against versions that do not start, not against versions that
  are wrong.
- **A hang before the system runs needs a watchdog.** If the kernel hangs
  before anything can start a timer, only a hardware watchdog, a person or
  a power cut restarts the machine, and only then is the next try counted.
- **State is not in the slots.** Data a new version converts, a database
  migrated to a new format, is not rolled back by starting the old slot.
  A system that converts state has to keep a copy or convert only after the
  new version is declared good.
- **Falling back is also rolling back.** The previous slot is an older
  version, perhaps with a known flaw. Anyone who can make the new version
  fail, or rewrite the boot entries, can make the machine run the old one.
  A minimum version kept where the attacker cannot lower it, such as a TPM
  counter raised once a version is good, closes this.
- **Two copies, half the room.** Each slot must hold the largest system the
  machine is to run in its lifetime. A system that outgrows its slot needs the disk laid
  out anew.
- **Several disks, several boot partitions.** A machine with an EFI System
  Partition on each of several disks has to write every update to all of
  them, or it starts a different version depending on which disk the
  firmware picks.

## Where atomos uses it

- Every atomos boot disk has two system slots, each with its verity tree,
  laid out once at installation and never rewritten by an update, as
  [Image-based and stateless](../../concepts/image-based-and-stateless.md)
  explains.
- atomos writes each update itself into the free slot, gives the new
  version's boot entry three tries, and keeps it only once it reaches
  `boot-complete.target`, as
  [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  explains.
- The checks are derived from what the machine runs: a unit that something
  its configuration names cannot do without is a requirement of
  `boot-complete.target`.
- Once a version is good, its day is written into a counter in the TPM, so
  an older version is refused even though its signature holds.
- What to do when a machine falls back is in
  [Troubleshoot a boot](../../guides/installing/troubleshoot-a-boot.md).

## Specifications

- [Boot Loader Specification](https://uapi-group.org/specifications/specs/boot_loader_specification/),
  the UAPI Group's boot entries and their counter of tries
- [Automatic Boot Assessment](https://systemd.io/AUTOMATIC_BOOT_ASSESSMENT/),
  systemd's description of boot counting and `boot-complete.target`
- [systemd-bless-boot.service](https://www.freedesktop.org/software/systemd/man/latest/systemd-bless-boot.service.html),
  the service that marks a version good
- [Discoverable Partitions Specification](https://uapi-group.org/specifications/specs/discoverable_partitions_specification/),
  the partition types of the slots
- [A/B (seamless) system updates](https://source.android.com/docs/core/ota/ab),
  Android's description of the same principle

## Related

- [dm-verity](dm-verity.md), the read-only system a slot holds
- [Unified kernel images](unified-kernel-images.md), the file each boot
  entry is
- [TPM 2.0 and measured boot](tpm.md), where a minimum version is kept
- [Services and systemd](../linux/services-and-systemd.md), units, targets
  and what failed means
- [Availability and failure domains](../availability/availability-and-failure-domains.md),
  why a machine must recover without a person
