# unbuilt-storage-pools

**A machine's pools are not created yet.** · Category: not built yet ·
Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

The configuration declares pools, on an installation or a virtual machine.

## Why it warns

Each pool is imported at boot by a unit of its own, and its datasets are
mounted from it ([`storage`](../modules/storage.md), decision 0054). Nothing
creates the pool or its datasets yet: the machine is to create them at its
first start (Q-370, roadmap M19.5). Until then the import fails at boot,
visibly, a service that keeps its state on the pool does not start, and the
journal stays in memory.

## What to do

Acknowledge it while the pools are not created by the machine; or create the
pool by hand as [`storage`](../modules/storage.md#creating-a-pool-by-hand)
says, which the import then finds.
