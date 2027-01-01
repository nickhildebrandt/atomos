# unit-at-the-workload-s-throttle

**A unit of the workload is throttled no lower than the workload itself.** ·
Category: configuration sense · Kind: [refused](README.md#four-kinds) -- an
error, never acknowledged.

## What it says

Every unit that runs beyond its start is throttled above the memory it
needs (`MemoryHigh=`), and ended above that only where it parses what an
attacker writes
([decision 0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)
item 8): an operator's service above what its `memory_needed` field says,
256 MiB where it says none. The workload's slice is throttled as well, by
the rule `atomos-init` lays at every start
([decision 0152](../decisions/0152-layer-isolation.md) §4). The build
reckons the workload's throttle at the image's least memory -- what the
image needs at the minimum, out of the `MemTotal` a machine of that memory
reads, as the workload's bound of tasks is reckoned
([`workload-tasks-beyond-its-bound`](workload-tasks-beyond-its-bound.md))
-- and reads the throttle of every unit of the workload, each in bytes
as systemd reads its `MemoryHigh=`. Where one is at or above the
workload's, the build is refused. It names each such unit with its
throttle, the workload's, the least memory, and the least memory from
which the workload's is above it.

A unit throttled by a share of the machine's memory, or not at all, is
not read: the workload's own bounds hold it. An operator's service does
not meet it either: what it says it needs, 256 MiB where it says none,
counts into the image's least memory, which is one whose workload is
throttled above it and 83 MiB more, the room its siblings take beside it
at its bound (`SERVICE_SIBLINGS_ROOM`; Q-505: an image's requirements
derive from what it contains).

## Why it is refused

A unit throttled below the workload's throttle is held back on its own
as it reaches its bound, and every other unit of the workload runs on. A
unit throttled at or above it reaches the workload's throttle first: the
kernel then holds back the whole workload, each unit beside it with it,
for one unit's growth.

## What to do

Throttle the unit the finding names lower, or give the machine the memory
the finding names.
