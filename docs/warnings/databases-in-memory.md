# databases-in-memory

**PostgreSQL keeps its databases in memory, and loses them at every reboot.**
· Category: configuration sense · Acknowledgeable: Yes, with a reason —
[acknowledging a warning](README.md#acknowledging-a-warning).

## What it says

The configuration declares PostgreSQL's databases (`postgres`, Q-141), and
the machine has no pool to keep them on. The server runs all the same, its
data in memory, as the rest of the machine's state is (Q-172): the databases
are made empty at every boot. Said once, naming the block's line; a machine
with a pool keeps them on the first one, in a subvolume of their own, and is
not warned.

## Why it warns

A database is the one thing on a machine somebody expects to find again, and
here nothing does: what an app wrote is gone at the next reboot, a power cut
or an update, without an error to say so. On a machine meant to keep data
that is a loss nobody sees coming; on a test bench, or a machine whose apps
rebuild what they keep at every start, it is what was meant.

## What to do

Give the machine a pool: PostgreSQL keeps its data on the first one, mounted
at `/var/lib/postgresql`. Where it is meant to begin empty at every boot,
acknowledge the warning with why.
