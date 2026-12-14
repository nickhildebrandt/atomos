---
type: explanation
area: updates
---

# Updates and boot assessment

An atomos machine never changes its running system. It writes a whole new
version beside the one it runs, starts it, and keeps it only if it comes up
healthy; otherwise it starts the version it ran before, without anyone at its
console. This page explains how a machine writes an update, how it decides
that the new version works, and where that decision has its limits.

## Two system slots

A machine's boot disk holds two system slots, each a partition for the system
and one for its verity hash tree, laid out as the UAPI Group's Discoverable
Partitions Specification names them. One slot holds the running version; an
update goes into the other. The partition table is written once, when the
machine is installed, and never by an update.

The system in a slot is read-only and checked block by block against a hash
tree whose root is on the signed command line of its unified kernel image
(dm-verity). So the version a machine starts is exactly the version that was
signed, byte for byte, or it does not start.

## Writing an update

{{#diagram updates-and-boot-assessment}}

`atomos release` publishes a version: its system, its verity tree, its unified
kernel image and a manifest that lists each part with its size and SHA-256,
signed by an administrator. The machine looks for a new version 15 minutes
after it starts and every six hours after that, once its clock is set by NTS,
since a manifest's age is only as good as the clock that reads it.

Two services share the work, each confined to its half. One fetches the
manifest and the parts over HTTPS and has no access to a disk; the other has
no network and writes only the free slot. Before a byte is written, the
manifest has to hold:

- It is signed by one of the project's administrators.
- Its version is newer than the running one, so an attacker cannot send an
  older version with a known flaw.
- It has not expired: a manifest is valid for 30 days, so a mirror that keeps
  serving an old one is noticed, as The Update Framework recommends against
  a freeze attack.

The writer then streams each part into the free slot, holding it to its
SHA-256 as it goes, and adds a boot entry for the new version only when every
part is in place. A write that stops halfway leaves a slot nothing starts.

## Trying the new version

The boot entry's filename carries a counter of tries, as the UAPI Group's
Boot Loader Specification describes for automatic boot assessment: an entry
named `+3-0` has three tries left. On each start, systemd-boot picks the newest
entry with tries left and counts one off before it starts it.

The new version is good when it reaches `boot-complete.target` with no unit
failed. `systemd-bless-boot` then takes the counter off the entry's name, and
the version stays. A start that does not get there is retried:

- `atomos-init` cannot start the system, and restarts the machine after a
  minute.
- The kernel panics, and the machine restarts after ten seconds.
- A unit that would stop the machine, such as the one that opens the vault,
  restarts it instead while the version is on trial.
- No good mark comes within 15 minutes of the vault opening, and a timer
  restarts the machine.

When the tries are used up, systemd-boot starts the previous version, which
never stopped being there. The machine does not write the failed version
again.

## What this protects, and what it does not

- **A slow but healthy start is kept**; a start that hangs past 15 minutes is
  not. The limit is generous on purpose, and it is the limit.
- **A start that hangs before the system is up** waits for a watchdog, a
  person or a power cut: nothing of the system runs yet to count the time.
- **Good means no unit failed**, not that the machine does its job. A health
  check derived from what the machine is for is planned.
- **Two builds in the same minute are the same version**: a version is the
  build's time, to the minute, in UTC.
- **A version pinned at the boot loader is not updated**, and the claim that
  updates are not pinned fails, so a forgotten pin is seen.

## Related

- [Update the machine](../get-started/update-the-machine.md)
- [Image-based and stateless](image-based-and-stateless.md)
- [Trust and keys](trust-and-keys.md)
- [Troubleshoot a boot](../guides/installing/troubleshoot-a-boot.md)
