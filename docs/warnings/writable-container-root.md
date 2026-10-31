# writable-container-root

**A container may write to its own root.** · Category: security ·
Acknowledgeable: Yes, with a reason, and a build error until it is —
[settings that weaken the machine](README.md#settings-that-weaken-the-machine).

## What it says

A container says `writable: true` (Q-261): its root is not read-only, as every
other container's is. Said once for each, naming the line.

## Why it warns

A container's root is the image it was started from. Read-only, nothing that
runs in it -- a request that found a hole among it -- can change the programs
it runs: what it writes goes to `/tmp`, `/run` and `/var/tmp`, memory of its
own, and the next start is the image again. Writable, the same request can
replace a program and wait for it to be run, and every start until the
container is made again from its image runs what it left. Its writes are kept
in memory, in Podman's store, and are gone when the machine starts again; not
before.

## What to do

Find where the image writes -- its journal says `Read-only file system` at the
first write, with the path -- and see whether it is somewhere a tmpfs serves:
an image that writes its cache under `/var/cache` writes nothing it needs
after a start. Where it has to write its root, acknowledge the warning with
what it writes and why.
