# 0023 — The copies last

**Date:** 2026-10-05
**Question:** A file the configuration copies in is what an operator edits
most. What does a build cost after one such edit, and what does it cost once
the copies are the last step of the build rather than wherever their module's
name sorted?
**Answer:** **65 to 73 seconds before, 1.4 seconds after.** Before, a changed
`motd` ran thirteen of eighteen steps again — the firewall, the kernel, the
locale, every service — because every step after a changed one has a new key.
After, it runs one.

---

## Input

`examples/office-gateway.atomos.yaml` and its `motd`, copied to a directory of
their own, built with the release binary into the cache every build on this
machine shares (`$XDG_CACHE_HOME/atomos`, btrfs on NVMe). Each binary built
the configuration once first, so that its own steps were in the cache; then
the `motd` was given new contents before every build, and the two binaries
took turns, so that whatever else the machine was doing fell on both. The swap
was full throughout, which is why the old order's times spread.

## Results

| Order | Build after the `motd` changed | Steps run, of 18 |
| --- | --- | --- |
| Copies after `account`, `users` and `packages`, and otherwise by name | 64.9, 73.3, 70.7 s | 13 |
| Copies last | 1.41, 1.43, 6.19 s | 1 |

The 6.19 s is the store's walk of itself, which the first write of a build
does ([0018](0018-a-walk-per-write.md)) and which waited on a disk the other
binary had just filled. A build with nothing changed takes 1.35 to 1.40 s with
either order, so after the edit almost all that is left is encoding the image,
whose compressed blocks are kept: only those the new `motd` lands in are new.

## Why the order was what it was

The registry places a module after the ones it names and, where that leaves a
choice, by name. `files` named the account, user and package modules, so it
came in the same round as the firewall, the kernel and every service — and
first among them, because `f` sorts early. Nothing chose that. Its own comment
gave the reason it should come later: a package installed after a copy can
replace it, because a package's files are no module's to guard, and dpkg keeps
only a changed configuration file. That held for the `packages` step and for
none of the eleven other modules that install one.

## What changed

`files` names every other module, and a test of the order requires it to be
last, so a module added without being named there is found
([`files`](../modules/files.md)). A copy onto a file a module writes is still
refused by the build whatever the order: one file has one writer (§11c).
