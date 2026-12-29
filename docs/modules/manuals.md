# manuals

## Summary

The documentation in the image is documentation somebody can read. The base
image strips the manual pages out of every package it installs, and this project
stopped inheriting that decision: **an atomos machine is one where `man nft`
works** for somebody at the console at three in the morning, with no network and
no second machine to look things up on ([Q-055](../QUESTIONS.md)).

That takes two halves. The pages are kept by the [package module](apt.md)'s own
`dpkg` configuration. This module provides the other half — the reader — by
installing `man-db`, and turns off the nightly job that comes with it. It runs
on every image, as one step.

## Parameters

None, and there will not be one. Nothing in the configuration addresses this
module: a machine where the documentation cannot be read is not a machine this
project builds, and a switch for it would be a switch somebody turns off to save
a few megabytes and regrets at three in the morning
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)).

What decides which pages are there is everything else the configuration
installs: every package keeps its pages, so `packages`, `hardware` and the
modules that install software on their own account each bring theirs.

## Prerequisites

[`system-file`](system-file.md), [`systemd-unit`](systemd-unit.md),
[`apt`](apt.md) and [`packages`](packages.md). `man-db` is installed through the
package module like every other package
([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)), and the
timer is turned off through the unit module.

## Declared ports

None.

## Hardening

What it costs is `man-db` and `groff`, a few megabytes. What it does **not**
pay for:

- **The daily timer.** `man-db.timer` rebuilds the index of manual pages every
  night. The pages in a read-only image do not change between boots, so the only
  thing a nightly run could do is write a fresh copy of the same index into the
  RAM overlay. So the timer, and `man-db.service` it starts, are not in the
  image: dpkg leaves both out of the package as it unpacks it, by a
  `path-exclude` of the [package facility's](apt.md#hardening) own
  configuration, and there is nothing for the image's preset to decide. Left
  out rather than shipped and disabled, because a unit nothing starts and
  whose work is done another way is only something to read past.
- **The index built during the build.** `/var/cache/man` is made inside the build
  sandbox. It is a database of inode numbers and timestamps of a tree that will
  not exist again — the same shape as `ldconfig`'s cache, which made every image
  differ from the last — and `man` finds a page without it. The package module
  empties the directory after every install, so the index never reaches the
  image; the directory itself is `man-db`'s and stays
  ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)).
- **No index built during the build at all.** `man-db`'s trigger rebuilds the
  index after every later install that brings a manual page, and the package
  module empties it again each time: thirteen runs of `mandb`, a third to two
  thirds of a second each, in a desktop's build. Debian's switch for package
  builds is the debconf answer `man-db/auto-update` (Debian bug #554914), which
  `man-db` keeps as the file `/var/lib/man-db/auto-update` its trigger reads.
  The step takes that file out once the reader is installed, so every later
  trigger says `Not building database; man-db/auto-update is not 'true'.`; no
  package ships it, and nothing on the machine reads it. §12a keeps what a
  package installs; this file is none of that, but the debconf answer its
  script records, configuration state of the package tooling, which leaves
  the finished image whole with debconf's own database
  ([Q-402](../QUESTIONS.md#settled)). This rests on two facts of Debian's
  `man-db`, and the package tests' real install holds both: its script writes
  the file, and with the file taken out, the trigger a later install sets off
  says `Not building database` and builds nothing.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `manuals:not_shipped/man-db.service` | L3 | `systemctl show --property=LoadState man-db.service` says `LoadState=not-found` | The service the timer would start is not in the image either |
| `manuals:not_shipped/man-db.timer` | L3 | `systemctl show --property=LoadState man-db.timer` says `LoadState=not-found` | The index is made with the image, and no timer remakes it on a machine that rebuilds nothing: systemd finds no file of the timer anywhere it reads units |
| `manuals:readable` | L3 | `man --pager=cat nft` prints `SYNOPSIS` on a line of its own | A manual page can be read on the running machine, formatted -- the pages are there, *and* the reader, *and* groff with every file it needs: a groff file left out of the image wrongly fails it, where finding the page alone (`man -w`) would not. `nft` because the [firewall](firewall.md) is on every machine, so its page always is too; `cat` stands in for the pager. The needle is a heading as groff sets it: the page's source says `.SH "SYNOPSIS"`, and `man` says `No manual entry for nft` when it finds nothing. Broken by moving the page aside |

The claim is made about every image, from no field ("from manuals (default)").

The module's own tests (`crates/atomos-modules/tests/manuals.rs`) are L1,
against a sandbox that leaves behind what `man-db` leaves behind: the reader is
asked for, dpkg is told to leave the timer and its service out, the index in `/var/cache/man`
does not reach the image while the directory does, the record that has every
later install build it again is taken out, and the step says what it is
for.

## Pitfalls

**There is no block to turn it off**, and writing one is an unknown field:

```yaml refused syntax
# gw01.atomos.yaml
manuals: false
```

**`man` works; `apropos` starts empty.** `apropos` and `man -k` search the
index, and the image carries none. `mandb` builds one on the running machine,
into the RAM overlay, where it lasts until the next boot.

**A page is only there if its package is.** `man btrfs` works on a machine
whose configuration installs `btrfs-progs`, and nowhere else.

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

A machine whose package brings programs of its own, for a disk another
system formatted as Btrfs. The package's pages come with it:

```yaml
# laptop.atomos.yaml
packages:
  - btrfs-progs
```

## See also

- [apt](apt.md) — which keeps the pages, and takes the build's index out again
- [packages](packages.md) — what decides which pages there are
- [firewall](firewall.md) — whose page the claim asks for
- [How a package is installed](../build/modules.md#how-a-package-is-installed-is-this-projects-decision)
