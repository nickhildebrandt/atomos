# 0010 — The tree being built is data, not a directory

**Date:** 2026-09-24, amended 2026-10-11 for Q-117 · **Status:** amended; accepted, confirmed by the owner
([Q-032](../QUESTIONS.md), recorded 2026-12-25 on the review of M0.129);
amended by Q-117 (c); taken while the document was silent. The boundary's
mechanism amended by the owner's decision Q-117 c: the tree is written out
once a build and kept, and each run reads back only what it changed (below)
· **Paragraphs:** §3, §13, §15.4; master prompt sections 4.1 and 17 ·
**Amended by:** the owner's answer Q-117 (c): the tree written out once a
build and kept

## Context

Three pieces existed and did not meet. [`atomos_oci`](../build/registry.md)
reads a layer **as data** and deliberately decides nothing about ownership. The
[squashfs writer](../output/squashfs.md) takes ownership **as an argument**.
Between them sat `Rootfs`, the handle a module writes through — and it was a
directory on disk.

That is the one shape the other two were built to avoid, and it shows up the
moment a module needs an owner:

- A build runs **unprivileged** (§15.4). No process here can give a file to
  `root`, and almost every file in a root filesystem is root's.
- The first module that needs this is the account module: a home directory
  belongs to the account, and the file of its keys is root's in the
  account's group. There is no `chown` a build may make.

So a directory-backed tree needs either a table of ownership beside it — two
things that can disagree — or the sandbox in place before anything can be
written at all, which is what v1 did and what [Q-029](../QUESTIONS.md) weighed
and rejected for the layer reader.

## Decision

**`Rootfs` holds the image as data:** path → contents, mode, owner, extended
attributes. The base image is folded into it (`Base::into_rootfs`), modules
write into it, and the packer is handed it (`bootstrap::tree`). Nothing between
the registry and the finished image touches the disk.

A module gets `&mut Rootfs` rather than `&Rootfs`, because writing into it is
now what it is: changing a value, in a build that runs one step at a time
(§14).

## Alternatives

| | What it would have cost |
| --- | --- |
| **A directory plus an ownership table** | Two sources of truth for one fact, and the table is authoritative for the half the filesystem cannot hold. The same argument Q-029 made against writing layers out |
| **A directory inside a user namespace** | Ownership is real and there is no table — at the cost of the sandbox existing before anything can be packed, and of every test needing one. v1 did this |
| **Stream into the packer** | Bounded memory, but the packer would have to take entries in the order modules produce them rather than the order squashfs wants, and no module could read what an earlier one wrote |

## Consequences

**What it makes easy.** Ownership without privilege. A packer handed the tree
directly. Tests that read what the build produced without a temporary directory
or a cleanup path — the test for "this file is `0644` and root's" is now an
assertion rather than a `stat`. And a **symbolic link the base image shipped
cannot redirect a write**: the tree knows that `/lib` is a link to `usr/lib`, so
a module writing to `/lib/systemd/system` is refused rather than quietly
writing through. On a directory that check could only see links the build had
made itself.

**What it makes hard.** Anything that wants a real filesystem — and there is
one such thing coming: the [apt module](../QUESTIONS.md) runs inside the build
sandbox, and `dpkg` needs a directory. That boundary is now explicit: the
sandbox materialises the tree it is given, runs, and reads the result back as
entries — the same shape as reading a layer. Making it explicit is worth more
than the copy it costs, because it is the one place in the build where
something outside our code touches the image.

**Amended for Q-117 (way c).** The copy, out and back at every package step,
grew with the image rather than with the step, and became most of what a small
step cost besides apt. So the sandbox now writes the tree out **once a build
and keeps it**: each run lays it under the programs as the lower layer of an
overlay with a fresh upper layer, reads back only that upper layer — what the
programs changed, as the kernel recorded it — and folds it into the kept tree
for the next run; what modules changed in memory between two runs is written
beside the tree and moved in. The tree stays data: the image in memory is
what the build is, the copy on disk is brought up to date *from* it, and a
copy that cannot be shown to be the image — another image's, or one a failed
run left — is written out whole again rather than trusted
([the sandbox](../build/sandbox.md#what-it-does),
[measurement 0030](../measurements/0030-the-tree-kept-from-run-to-run.md)).

**What it costs in memory.** The image is in memory, whole, which is already
Q-029's settled position and already
[measured](../measurements/0004-squashfs-writer-against-mksquashfs.md): 262 MiB
peak for a 75 MiB tree. This decision does not change the ceiling; it moves the
rest of the build inside the same one.

**What it would cost to reverse.** The module interface — `write`, `put`,
`link`, `read`, `remove` — is the same either way. What would have to come back
is the ownership table, and every caller that sets an owner would have to be
found again.

## Related

- [The base image](../build/registry.md) — where the entries come from
- [What a module is](../build/modules.md) — the tree a module writes through
- [Q-029](../QUESTIONS.md) — the memory approach this follows
