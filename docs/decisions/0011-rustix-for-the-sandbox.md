# 0011 — `rustix` for the four syscalls the sandbox needs

**Date:** 2026-09-24 · **Status:** superseded in part; accepted ·
**Paragraphs:** §3, §4, §15.4, §15.5 · **Superseded in part by:**
[0125](0125-atomos-syscall.md)

> **Superseded in part 2026-12-20** by [decision 0125](0125-atomos-syscall.md)
> (the owner's A-2 of 2026-12-18; marked by reconciliation R-51): the
> kernel's interface is reached through `atomos-syscall` -- rustix 1.1.6
> adopted and trimmed, every `unsafe` of it in its `raw` module -- and no
> longer through the `rustix` crate this record names; what it says of the
> calls themselves stands.

## Context

The build sandbox needs four things the standard library does not expose:
`unshare`, `mount`, `umount2` and `chroot`. Every one of them is a raw syscall,
and every crate in this workspace except `atomos-init` carries
`#![forbid(unsafe_code)]` (§3).

That leaves three ways to make the call.

## Decision

**`rustix`, with the `thread`, `mount`, `process` and `fs` features.**

It wraps the syscalls in safe functions, so the sandbox keeps `forbid` and the
project keeps its "one file with `unsafe` in the entire workspace" property
(§3). §3's other half is satisfied for the same reason libzstd is: this is a
library we resolve, pin, audit and ship, not a program we hope is installed.

## Alternatives

| | What it would have cost |
| --- | --- |
| **A second `unsafe` allowlist entry** | The workspace's strongest claim — one file, in PID 1, with `unsafe` in it — becomes two files, one of which is on the build path. Each of the four calls would need its own `SAFETY` block and a test pinning its precondition (§3), which is real work to get right and no safer than a crate that has already done it |
| **`libc` directly** | The same `unsafe`, without the work already done, and with the argument marshalling written by us |
| **`nix`** | Comparable, and a larger surface: it wraps most of POSIX where `rustix` can be cut to four features |

## Consequences

**Not a new name in the supply chain.** `rustix` 1.1.5 is already in
`Cargo.lock`, pulled in by the `tar` crate the OCI tests use. Making it direct
adds a declared edge, not a dependency.

**The features are the scope.** `thread` for `unshare`, `mount` for the bind
mounts and `umount2`, `process` for `chroot`, `fs` for the extended attributes
the image carries. Anything else it can do is not compiled in, which is the
review surface this decision is about.

**What it does not solve:** mapping more than one id inside the namespace still
needs `newuidmap` and `newgidmap`, because the kernel checks the *calling
process's* capability whatever language made the call. That is §15.4, and it
predates this.

## Later

**2026-10-05.** The sandbox makes the tree its root with `pivot_root` rather
than `chroot`, mounts a `/proc`, a `devpts` and two `tmpfs` of its own, and
unshares a PID and an IPC namespace as well — a `chroot` is one a process that
is root in its namespace can climb out of, and the build machine's `/proc` led
to its whole filesystem. The calls are more than four now; the features are the
same four, and still no `unsafe`.

## Related

- [decision 0008](0008-link-libzstd.md) — the same argument, for a C library
- [decision 0010](0010-the-tree-is-data.md) — why the sandbox is a boundary rather than where the build lives
- §15.4 and §15.5 — what the sandbox may invoke, and why

**2026-12-12.** The namespace maps a range of subordinate ids again, through
`newuidmap` and `newgidmap` (decision 0055); rustix's `thread` feature also
drops the programs' supplementary groups and the capabilities they never need
from their bounding set, and sets `no_new_privs`. The owners emulation's
`nix` and libseccomp, which decision 0050 added beside it, are gone.
