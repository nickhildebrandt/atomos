# pool-without-integrity

**A pool finds its checksum errors and does not repair them.** · Category:
security · Acknowledgeable: Yes, with a reason, and a build error until it is
— [settings that weaken the machine](README.md#settings-that-weaken-the-machine).

## How much it weighs here

Weighed by the factors on its own path (Q-338, M3.30), never by the
machine's level: the pool's data, two, and one less where a backup keeps another copy. Where they add up to two or more, it is a
build error until it is acknowledged; below, a warning. It says which, by
which factors -- and an acknowledgement the weighing no longer asks for is
said to be no longer needed.

## What it says

A pool says `mirrored: false`: btrfs checks every block it reads
against its checksum, and a pool with one copy of each finds a block that
rotted on its disk and cannot repair it.

## Why it warns

Integrity is detection and repair together (§12). A pool of one disk detects
a block that changed under it and answers the read with an error: what the
block held is gone, unless a backup has it. With two disks btrfs keeps a
second good copy and mends the bad one from it, at the moment it is read and
at every scrub. So the default is `true`, and a pool that cannot hold to it
says so in so many words — and, since round 15's rule 3.1, acknowledges it
with a reason before anything is built.

A virtual machine's pool is the common case: one partition on one virtual
disk, whose redundancy is the hypervisor's storage to give.

## What to do

Give the pool a second disk and drop `mirrored: false`. Where the
pool is one disk on purpose — a virtual machine on redundant storage, a
machine whose data is all in a backup — acknowledge the warning with that
reason:

```yaml
acknowledge:
  - warning: pool-without-integrity
    because: the hypervisor keeps the virtual disk on mirrored storage
```
