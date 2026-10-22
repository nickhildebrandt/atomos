# 0057 — Files with the same contents, stored once

**Date:** 2026-10-22
**Question:** The squashfs writer stored every file's contents, however many
files had the same ones; `mksquashfs` stores them once, and the writer said
it would be "an optimisation to measure". A container's image is written into
the store once for each range of ids a container runs it in (Q-259), and the
root filesystem is held in memory as the image has it. What does storing
equal contents once save, in the image and in memory, and what does it cost
in time?
**Answer:** **Three to six per cent of every image, the same off the memory a
machine holds at rest, and no time: packing without kept blocks is four to
six per cent faster.** A Debian image without containers is 6.1 MB smaller,
most of it Intel's microcode files for processors of one family and Debian's
`copyright` files, one per package of a source; four containers of one image,
each in ids of its own, 13.9 MB, as three of the four copies are now only
their metadata; the kiosk 16.6 MB. A machine without containers has 6.0 MB
more memory at rest, the one with four 13.6 MB. A build that keeps its
compressed blocks takes as long as before; one that has none packs the kiosk
in 10.2 to 10.6 s instead of 10.9 to 11.1 s, as what is stored once is
compressed once.

---

## Input

Four configurations, as [0056](0056-what-a-container-costs.md) and
[0054](0054-what-a-site-costs.md) have them: `bare`, a virtual machine with
one network it joins and SSH; `four`, the same with four containers of
Traefik's `whoami`, each alone on a network of containers and so each in a
range of ids of its own; `sited`, a router with a pod of one `whoami` behind
Caddy, its vault and the internal CA's root; and `kiosk`, the repository's
`examples/kiosk.atomos.yaml` -- Chromium and Weston -- with its network bound
to a socket so that it builds without settings. Built by `atomos build` from
`b941204` and from the change that stores equal contents once on it, the two
programs kept side by side.

How much a writer that stores equal contents once would save was first
estimated on the images as they were: their squashfs unpacked by
`unsquashfs`, every regular file that is not a hard link of another grouped
by length and SHA-256, and each group's contents but the first's counted, as
they are and as `zstd -15` compresses them alone.

## Hardware

An AMD Ryzen 7 PRO 8700G, 8 cores and 16 threads, 60 GiB, Linux
6.12.107+deb13-amd64; the images booted in QEMU 10 with KVM, 2 GiB and two
processors.

## Method

Each configuration built eight times in a row, the two programs taking turns,
every build warm: its steps and its compressed blocks kept. The size of the
root filesystem and of the boot image from what the build says; the wall
clock of the whole command.

Packing without kept blocks, measured on its own: a program of 70 lines,
outside the repository, reads an image's tree whole into memory -- `four`'s
and `kiosk`'s, unpacked by `unsquashfs` -- and times `squashfs::write` on it
twice, built once against the writer as it was and once against the new one,
the same compiler settings for both (Cargo's `release`). Run four times each,
taking turns.

`bare` and `four` as the new program builds them, booted once each, and as
in 0056 twenty seconds after SSH answered:
`grep -E "^(MemAvailable|Shmem):" /proc/meminfo`.

## Raw numbers

Estimated, before anything changed:

| | Files | Groups of equal contents | Copies beyond the first | Their bytes | Compressed alone |
| --- | ---: | ---: | ---: | ---: | ---: |
| `bare` | 11,824 | 87 | 232 | 7.1 MiB | 5.8 MiB |
| `four` | 13,885 | 451 | 1,641 | 26.4 MiB | 13.7 MiB |

`bare`'s largest: Intel's microcode for processors 06-8f-04 to 06-8f-08, one
file five times, 3.7 MB; the microcode of five more families; `copyright` of
the packages built from one source -- `util-linux`'s ten, Kerberos's four,
D-Bus's six; `evdev.xml` and `base.xml` of the keyboard layouts.
`four`'s: the three further copies of `whoami`, 17.7 MB, and of its
`ca-certificates.crt`, 0.7 MB.

The root filesystem, in bytes, every build of a configuration the same:

| | Before | After | Smaller by |
| --- | ---: | ---: | ---: |
| `bare` | 192,585,728 | 186,441,728 | 6,144,000 (3.2 %) |
| `four` | 247,005,184 | 233,062,400 | 13,942,784 (5.6 %) |
| `sited` | 256,720,896 | 250,413,056 | 6,307,840 (2.5 %) |
| `kiosk` | 584,339,456 | 567,758,848 | 16,580,608 (2.8 %) |

The boot images are smaller by the same: `bare` 231,373,312 and 225,229,312,
`four` 285,810,688 and 271,867,904.

Warm builds, the wall clock in milliseconds:

| | Before | After |
| --- | --- | --- |
| `bare` | 1,469, 1,498, 1,500, 1,469 | 1,458, 1,493, 1,479, 1,516 |
| `four` | 1,649, 1,682, 1,698, 1,665 | 1,622, 1,642, 1,652, 1,632 |
| `sited` | 1,672, 1,697, 1,687, 1,685 | 1,683, 1,667, 1,659, 1,743 |
| `kiosk` | 2,162, 2,185, 2,175, 2,174 | 2,155, 2,148, 2,167, 2,147 |

Packing without kept blocks, in seconds:

| | Before | After |
| --- | --- | --- |
| `four` | 3.714, 3.739, 3.625, 3.621 | 3.605, 3.427, 3.557, 3.437 |
| `kiosk` | 11.094, 10.909, 10.914, 10.976 | 10.231, 10.596, 10.391, 10.349 |

At rest:

| | `Shmem` before ([0056](0056-what-a-container-costs.md)) | `Shmem` after |
| --- | ---: | ---: |
| `bare` | 197,008 kB | 191,008 kB |
| `four` | 250,860 kB | 237,244 kB |

`unsquashfs -s` says "Duplicates are removed" of the new images, as of an
image `mksquashfs` makes; the reference oracle compares the two writers'
filesystems of one tree with two such files in it, and the kernel booted
every image of the acceptance tests from the new writer's.

## What it decides

- **Equal contents are stored once**, as `mksquashfs` stores them
  ([the writer](../output/squashfs.md)): every machine gains what the image
  loses, as its root filesystem is in memory, and a build pays nothing for it.
  The bytes decide, compared whole -- not a digest, and not the first blocks,
  which is what made `backhand` give one file another's data
  ([decision 0004](../decisions/0004-squashfs-writer.md)); only files whose
  length another file has are looked at, by their first and last four
  kibibytes before the whole.
- **A copy of a container's image per range of ids stays** (Q-259): what it
  cost in the image and in the memory at rest -- the image's compressed size
  again, 2.6 MB for `whoami` -- is now its metadata. What it still costs is
  the page cache: each copy's files are files of their own, read and cached
  apart.
- **Each file stays a file of its own**: its inode, owner, mode and
  attributes. Two files with one content are not one file; a hard link says
  that, and is still written as one.

## What is not measured here

The page cache of a container's image read in two ranges, which storing it
once does not share; and an image whose largest files are many and alike, as
a machine with several language runtimes may be -- the long run's of W12.
