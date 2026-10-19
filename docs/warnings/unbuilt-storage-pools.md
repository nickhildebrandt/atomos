# unbuilt-storage-pools

**An installation's pools are not made yet.** · Category: not built yet ·
Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

An installation's configuration declares pools.

## Why it warns

Each subvolume is mounted from its pool, and no pool is made or encrypted yet:
each mount fails at boot, a service that keeps its state there does not start,
and the journal stays in memory. Making the pool is the installer phase.

## What to do

Acknowledge it while the installer is not built; a virtual machine's pools are
made by the build.
