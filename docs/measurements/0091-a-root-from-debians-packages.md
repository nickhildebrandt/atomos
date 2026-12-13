# 0091 — A root from Debian's packages: dpkg made fast, or an unpacker of our own

**Date:** 2026-12-13
**Question:** With no OCI base image (Q-375, Q-400), every root -- an
image's, a build environment's -- is laid from Debian's essential and
required packages and installed by dpkg ([decision 0055]). Which installer:
(A) dpkg itself, made fast; (B) an unpacker of atomos's own, in parallel,
writing dpkg's database, with dpkg left only the maintainer scripts; or
(C) dpkg replaced altogether? And what does laying the root cost, against
fetching `debian:trixie-slim`?
**Answer:** **A, dpkg itself.** In the build sandbox's overlay, whose sync
calls are no-ops, a whole root -- 83 packages, the essential ones' files
laid and every package installed by dpkg -- takes **3.4 s** (0.7 s laying,
2.7 s dpkg), and the 170 packages of `examples/ci` 20.6 s (0.7 s, 19.9 s).
Unpacking is three quarters of dpkg's time for the root (1.98 of 2.68 s) and
less than half for `examples/ci` (5.8 of 13.0 s); an unpacker of our own
that unpacked everything at once would save at most 1.8 s and 5 s, and only
on a cold build -- the root is a cached step like any other. To be identical
it would have to reproduce what dpkg does between a `preinst` and the
unpack (diversions), `Replaces`, conffiles, file triggers and dpkg's private
database to the byte; it would not be identical for less, and it is not
clearly faster for more. C is rejected in writing: maintainer scripts call
dpkg's own programs. **The finding that matters is the overlay**: on btrfs
directly, the same root takes 20.1 s with `force-unsafe-io` and 57.2 s
without -- dpkg is waiting on its database's syncs, which `force-unsafe-io`
does not cover, for 95 % of the time; the sandbox's `volatile` overlay drops
them all. **And `debian:trixie-slim` gave every image Docker's
`policy-rc.d`**, which the build relied on and every machine shipped
(M15.30, below).

[decision 0055]: ../decisions/0055-packages-extracted-and-installed-by-dpkg.md

---

## Input and hardware

- **The root set**: every package trixie's indexes (2026-12-13, with
  `trixie-updates` and `trixie-security`) name `Essential: yes` or
  `Priority: required`, and what they need -- 83 packages, 34.4 MB, 63 of
  them the essential part (what `Essential: yes` names and what that needs
  within the set). Fetched from `deb.debian.org`.
- **The `examples/ci` set**: the 170 packages of `examples/ci`'s image as
  built before this change (its record), but `atomos-openzfs`, which is built
  from source; 178 MB, 59 of them essential.
- **Order**: the essential part first, then the rest in batches by
  `Pre-Depends` level -- the root set in 2 batches (19 and 1 packages), the
  `examples/ci` set in 3 (100, 9 and 2) -- as [`crate::resolve`] orders
  them, worked out here by a script that reads the same fields.
- AMD Ryzen 7 PRO 8700G (16 threads), 60 GiB, NVMe, btrfs, Linux
  6.12.121+deb13-amd64; subordinate ids 100000:65536. Under `nice -n 19` on
  a machine another build shared (load average 14 to 16): **wall times
  stray; CPU times (user and system, of every process a phase ran) do
  not**, and both are given.

## What the packages ask of an installer

Read from each package's control archive (`dpkg-deb --ctrl-tarfile`):

| | Root set (83) | `examples/ci` pool (203)¹ |
| --- | --- | --- |
| `preinst` | 11 | 25 |
| `postinst` | 27 | 46 |
| `prerm` / `postrm` | 14 / 19 | 21 / 32 |
| conffiles (packages / files) | 19 / 65 | 29 / 103 |
| `triggers` files | 46 | 87 |
| `dpkg-divert` in a script | 7 | 5 |
| `update-alternatives` in a script | 7 | 7 |
| debconf (`confmodule`) | 8 | 8 |
| a `config` script | 2 | 5 |
| `Pre-Depends` / `Replaces` / `Breaks` / `Conflicts` | 21 / 31 / 31 / 14 | 9 / 80 / 83 / 36 |
| a Perl script (`#!/usr/bin/perl`) | 0 | 0 |

¹ The package cache of the build before this change: the packages it
installed over `debian:trixie-slim`, the facility's environment's among them
-- not the slim image's own.

- **`preinst`** (root set): apt, base-files, base-passwd, dash,
  debian-archive-keyring, gzip, libc6, libpam-modules, libreadline8t64,
  login, passwd.
- **Diversions**: base-files, dash, dpkg, gzip, init-system-helpers, libc6,
  libreadline8t64 -- trixie's moves to `/usr` (DEP 17), which divert and
  undivert paths in `preinst` and `postinst`.
- **Alternatives**: bash, debianutils, dpkg, gawk, mawk, tar, util-linux.
- **Perl at build time**: no maintainer script is a Perl script, but
  debconf's frontend is: base-passwd, dash, debconf, libc6, libpam-modules,
  libpam-runtime, libpam0g and tzdata load `confmodule`, so `perl-base`
  (essential) runs in the sandbox while they configure. Of `examples/ci`'s
  own: ca-certificates, console-setup, iproute2, keyboard-configuration,
  libc6, linux-base, man-db, ucf.

## Time per phase

Medians of three rounds, wall and CPU (user and system) seconds; the
plain-btrfs rows one round each. "Lay" is the essential packages' `data.tar`
extracted with `tar -x --keep-directory-symlink` as the extractor lays them;
"dpkg" every `dpkg --install` of the set. In the overlay, as the sandbox
lays it (`volatile`, the build's own mount options):

| Set | Fetch (cold, 4 connections) | Verify (SHA-256) | Hand over | Lay | dpkg | Whole |
| --- | --- | --- | --- | --- | --- | --- |
| Root, 83 | 1.40 s, 34.4 MB | 0.02 s | 0.03 s | 0.72 s | 2.70 s (CPU 3.21) | **3.4 s** |
| `examples/ci`, 170 | -- | 0.10 s | 0.09 s | 0.67 s | 19.9 s (CPU 17.6) | **20.6 s** |

dpkg's own time, split into its phases (`--unpack`, `--configure --pending
--no-triggers`, `--triggers-only --pending`, each batch in turn):

| Set | Unpack | Configure | Triggers | dpkg in all |
| --- | --- | --- | --- | --- |
| Root, 83 | 1.98 s (74 %) | 0.69 s | 0.01 s | 2.68 s |
| `examples/ci`, 170 | 5.76 s (44 %) | 7.32 s | 0.01 s | 12.97 s |

Triggers, asked for as a phase of their own, are 0.01 s: dpkg processes
the triggers a package awaits before it counts as configured, so what
`ldconfig` and `man-db` cost is within the configure column. The kernel's batch is most of
`examples/ci`'s configure (3.5 s, its `postinst` running `depmod`).

The same unpack by `tar` alone, every package's `data.tar`, into one tree:

| Set | One after another | Sixteen at once |
| --- | --- | --- |
| Root, 83 | 0.95 s | 0.23 s (CPU 1.76) |
| `examples/ci`, 170 | 11.4 s (2.3 s at best) | 2.6 s (0.8 s at best) |

## Who waits for what: the fsync share

On btrfs, directly -- no overlay -- one round each:

| Set | `force-unsafe-io` | dpkg's default | CPU either way |
| --- | --- | --- | --- |
| Root, 83 | 20.1 s | 57.2 s | 3.5 s, 4.7 s |
| `examples/ci`, 170 | 79.3 s | 160.1 s | 17.4 s, 17.8 s |

`force-unsafe-io` takes away the sync of each unpacked file; it does not
take away the syncs of dpkg's own database -- `status`, `updates/`, the
`.list` files -- which dpkg writes and syncs at every state change of every
package. Those are what the 20 s are: CPU is 3.5 s of them. In the
sandbox's overlay, mounted `volatile`, every `fsync` and `syncfs` is a
no-op, and the root takes 2.7 s whether dpkg is told `force-unsafe-io` or
not (2.98 s and 2.70 s, within the rounds' spread). **95 % of dpkg's time on
a plain filesystem is syncs; in the sandbox it is none.** No `LD_PRELOAD`
(`eatmydata`) is needed or used: the overlay is the sandbox's own, and its
sync calls being no-ops is the kernel's documented behaviour of `volatile`
([measurement 0030](0030-the-tree-kept-from-run-to-run.md)).

## B: an unpacker of our own, with dpkg running the scripts

The most B could save is dpkg's unpack, less B's own: for the root 1.98 s
against 0.23 s, **1.75 s**; for `examples/ci` 5.76 s against 0.8 to
2.6 s, **3 to 5 s** -- on a cold build, once; a warm build runs no package
step. The configure, which B leaves to dpkg, stays as it is.

What B would have to do, to the byte, that dpkg does now:

- **A `preinst` runs before its package is unpacked** -- 11 of the root's
  83. A `preinst` that diverts a path (7 packages run `dpkg-divert`)
  changes where a *later* package's file lands; an unpacker that laid
  every file first would put it at the undiverted path. So B unpacks in
  dpkg's order after all, between scripts, and the parallelism is gone
  where it would count.
- **`Replaces`** (31 of 83): a file two packages hold is the later one's
  only where it replaces the other, and the other's file list loses it;
  otherwise dpkg refuses. B would keep a database of every file's owner, as
  dpkg does.
- **Conffiles** (65 files): unpacked as `.dpkg-new`, their MD5 recorded in
  the status file, renamed by `--configure`.
- **File triggers**: 46 of 83 packages carry a `triggers` file; a path
  unpacked under an interest (`/usr/lib/x86_64-linux-gnu` for
  `ldconfig`'s, `/usr/share/man` for man-db's) activates it. dpkg works this
  out during the unpack; B would compute it, and write `triggers/` in
  dpkg's format.
- **The database**: `status` (fields in dpkg's order), `info/<p>.list`
  (every path, directories included, in dpkg's order), `.md5sums`,
  `.conffiles`, the scripts, `.triggers`, `info/format`, `diversions`,
  `statoverride` -- dpkg's private formats, which change between releases
  without notice to anyone outside dpkg.
- **The differential test** would have to show all of that identical to
  dpkg's own result, on every set, for as long as dpkg changes.

## C: dpkg replaced

Rejected without a measurement. Maintainer scripts are programs that call
dpkg's own: `dpkg-divert`, `update-alternatives`, `dpkg-trigger`,
`dpkg-query`, `dpkg --compare-versions`, `dpkg-maintscript-helper`,
debconf's `dpkg-reconfigure`. Each reads and writes dpkg's database. A
replacement would reimplement all of them, or leave dpkg in the tree to
serve them -- which is A with a second installer beside it. Debian's
semantics are dpkg's; nothing else installs a Debian package as Debian
does.

## The decision

**A: dpkg installs every package, the extractor lays only the essential
packages' files before it, and the sandbox's overlay takes the syncs away.**

- B is not identical to A unless it reimplements dpkg's unpack and its
  database, which is the part of dpkg that changes between releases; and it
  is not clearly faster -- at most 1.75 s on a cold root, nothing on a warm
  one. The rule set for this block was: B only if identical and clearly
  faster. It is neither.
- Within A, dpkg is called as few times as its pre-dependencies allow: one
  `dpkg --install --force-depends` for the essential packages, then one per
  batch -- two for the root, three for `examples/ci`'s set. One call per
  package, as the slow reference, cannot even install a batch: `dpkg
  --install` of one package leaves it unconfigured when a package it
  depends on comes later in the same batch (7 such refusals in the root, 44
  in `examples/ci`'s). The reference with Debian's dpkg is therefore one
  `dpkg --unpack` per package, in the same order, and one `dpkg --configure
  --pending` after them.
- **The differential test, offline** (`the_same_root_the_slow_way`, the
  engine's `tests/offline.rs`), lays the test archive's root both ways with
  busybox's dpkg standing in for Debian's, and the reference there is one
  `dpkg --install --force-depends` per package: busybox's `--configure`
  writes the database back without the control fields of what it
  configured. Two things are left out of the comparison, both dpkg's record
  of how it got there rather than of what it made: its backup of the
  database before its last run (`status-old`; busybox's `status.udeb.bak`),
  and the order of the database's paragraphs, which busybox's dpkg writes
  in the order it last touched them and Debian's by name.
- `force-unsafe-io` stays in atomos's dpkg settings, said for what it is:
  in the overlay it changes nothing, and it is Debian's own word for a tree
  nobody needs durable.

## What `debian:trixie-slim` gave without saying so

The base image carried six files that change how packages install, which
the apt module took out before its first install (`NOT_OUR_DECISION`), and
a seventh it never named:

| File | What it does | Did the build depend on it? |
| --- | --- | --- |
| `/etc/dpkg/dpkg.cfg.d/docker-apt-speedup` | `force-unsafe-io` | No: atomos's own `99-atomos` says it, and the sandbox's overlay drops every sync anyway |
| `/etc/dpkg/dpkg.cfg.d/docker` | `path-exclude` for `/usr/share/doc`, `man`, `info`, locales, lintian, linda | Yes, for the slim image's own packages: they were installed under it, so the image held no documentation or manual page of theirs. Now every package of the root is installed under atomos's own rules (documentation and manual pages kept, locales but `C` excluded) |
| `/etc/apt/apt.conf.d/docker-clean` | apt deletes its archive cache after every run | No: apt is on no path |
| `/etc/apt/apt.conf.d/docker-gzip-indexes` | apt keeps its lists gzipped | No |
| `/etc/apt/apt.conf.d/docker-no-languages` | apt fetches no translations | No |
| `/etc/apt/apt.conf.d/docker-autoremove-suggests` | apt counts suggested packages as removable | No |
| `/usr/sbin/policy-rc.d` | `exit 101`: `invoke-rc.d` and `deb-systemd-invoke` start and restart no service | **Yes, twice over**: in the sandbox it is what kept a package's init script from starting its daemon (`invoke-rc.d: policy-rc.d denied execution of start`, twice in a build of `examples/ci`); and it **shipped**, in every image -- so on a running machine every `invoke-rc.d` was refused too |

atomos now writes its own `policy-rc.d`, with its reason, before every
package step's dpkg and takes it away after it (M15.30): no step's result,
and so no image, holds it.

### The root against `debian:trixie-slim`, once

Not a test of the pipeline: a comparison made once, on 2026-12-13, of the
root atomos lays with the image it replaces. `debian:trixie-slim` as Docker
Hub served it that day (`sha256:ab3b3c8c…`, made 2026-11-23), its packages
by `dpkg-query` and its tree by `podman export`; the root as `examples/ci`'s
build laid it -- the same 78 packages from the lock list's state, the
essential ones laid less what atomos's filters exclude, then `dpkg
--install --force-depends` and two batches, under atomos's
`dpkg.cfg.d/99-atomos` and its `policy-rc.d` -- by Debian's own dpkg in a
user namespace of subordinate ids, and listed there: every path, its kind,
mode, owner and contents.

**The packages are the same 78, by name.** atomos's resolver chooses
exactly the set debootstrap chose for Docker's image. (The script this
measurement's sets above were made with counted 83: it satisfied
`Pre-Depends: awk` with `gawk` and what that needs -- `libmpfr6`,
`libreadline8t64`, `libsigsegv2`, `readline-common` -- where the resolver
finds `mawk`, `Priority: required`, already chosen.) Seven are at newer
versions in the root, the archive's own security and point updates the
image was made before: `libc6`, `libc-bin`, `libssl3t64`,
`openssl-provider-legacy`, `libzstd1`, `login.defs` and `passwd`.

**The trees**, 4,602 paths in the root and 3,268 in the image; 3,254 in
both. Every difference, and why:

| Where | Only in the root | Only in the image | Why |
| --- | --- | --- | --- |
| `/usr/share/man`, `/usr/share/doc`, `/usr/share/info` | 997, 336, 8 | | Docker's `path-exclude` kept every manual page, info page and document but `copyright` out; atomos keeps them (Q-055). Of `doc`, the image had each package's `copyright` and nothing else |
| `/etc/dpkg/dpkg.cfg.d` | `99-atomos` | `docker`, `docker-apt-speedup` | Each builder's own decisions about dpkg, the image's unnamed (above) |
| `/etc/apt/apt.conf.d` | | four `docker-*` files | Docker's decisions about apt, which runs on no path here |
| `/usr/sbin/policy-rc.d` | | `exit 101` | Docker's, which shipped in every image; atomos's is there only while dpkg runs (M15.30) |
| `/etc/apt/sources.list.d/debian.sources`, `/var/lib/apt/extended_states` | | yes | Written by the image's build for apt; nothing asks apt here |
| `/etc/fstab`, `/etc/hostname`, `/etc/resolv.conf` | | yes | Written by debootstrap and Docker, no package's; atomos's modules write what a machine needs (`hostname`, the resolver), and `atomos-init` mounts without an `fstab` |
| `/var/lib/dpkg/available`, `cmethopt` | | yes | dselect's files, which debootstrap writes and dpkg itself does not need |
| `/var/cache/apt/archives`, `.../partial`, `/var/lib/apt/lists/partial` | yes | | Directories the `apt` package ships, which Docker's build emptied away after it |
| `/var/cache/ldconfig/aux-cache`, `/var/log/dpkg.log`, `/var/log/alternatives.log` | yes | | Left by the run; in an image atomos empties the first and makes the logs links to `/dev/null` (the [package module](../modules/apt.md)) |

Of what both hold, 64 files differ in contents and 4 in mode, none in kind
or owner:

- **47 files of the seven newer packages**, and their records under
  `/var/lib/dpkg/info` (`md5sums`, `shlibs`, `triggers`).
- **What a run computes from them**: `/etc/ld.so.cache` (another C
  library), `/var/lib/dpkg/status`.
- **What records its run's history**: `status-old`, `diversions-old`,
  debconf's `config.dat-old` and `templates.dat-old` -- each the state
  before the last run, of another sequence of runs.
- **`/etc/shadow`**: the day each account was made, the day of its run;
  in a build it is the archive's moment (Q-277).
- **`/usr/bin/perl5.40.1`**: a second name of `/usr/bin/perl` in both; the
  export writes it as a hard link, the listing of the root as a file.
- **The mode of `/usr/share/man/man1`, `man5`, `man7`, `man8`**: 0775 in the
  image, 0755 in the root. Docker's slimming made those four again, empty,
  under its own umask, after its `path-exclude` had kept every page out;
  in the root they are dpkg's, as the packages ship them.

Nothing else differs: every other path, every owner and every mode is the
image's. The 83.7 MiB of the root against the image's 75.2 MiB is the
documentation.

## Before and after on `examples/ci`

Before this change, `examples/ci`, machine `runner`, built as measurement
0086 builds it (`atomos` at develop `a3c6499e`, release build, `--cache` of
its own, `-y -v`):

| | Cold (no cache) | Packages cached; steps and recipe cold | Packages and recipe cached; steps cold | Warm |
| --- | --- | --- | --- | --- |
| Build | 328.6 s | 214.1 s | 49.3 s | 4.6 s |
| Root filesystem | 172.8 MiB, 14,882 paths | | | |
| UKI | 211.0 MiB | | | |
| Packages | 171 (7 of the slim image's upgraded) | | | |

After, the same machine, `atomos` of this change (release build), the same
procedure -- the cache emptied as each column says, the outputs placed in a
copy of the project -- run one after another on 2026-12-13 under `nice -n
19`, the machine shared (so single runs stray by several seconds):

| | Cold (no cache) | Packages cached; steps and recipe cold | Packages and recipe cached; steps cold | Warm |
| --- | --- | --- | --- | --- |
| Build | 156 s | 166 s | 32.1 s | 4.8 s |
| The root (step 1) | 4.6 s | 11.1 s | 3.5 s | cached |
| Root filesystem | 179.1 MiB, 15,813 paths | | | |
| UKI | 217.3 MiB | | | |
| Packages | 171, none upgraded | | | |

- **Build time**: 173 s less cold, 48 s less with the packages cached --
  most of both the OpenZFS step's, whose environment no longer starts from
  the base image and apt (below), and cold also the base image's own
  download; with the recipe kept, 17 s less -- no base image to fetch, fold
  and upgrade before the first step, where the root is now a step of 3.5 to
  11 s; warm, the same. The machine was shared in both, so a few seconds
  of each are noise.
- **The same 171 packages**, by name; none upgraded, since none came older
  than the archive.
- **931 paths more, 6.3 MiB more**: 939 paths the image has now and did not
  -- 610 under `/usr/share/man`, 311 under `/usr/share/doc`, 8 under
  `/usr/share/info`, the root's own documentation, which Docker's
  `path-exclude` had kept out (Q-055 keeps it); 7 directories of man-db's
  cache for the languages of those pages; and the three directories `apt`
  ships, `/var/cache/apt/archives` and its `partial`, and
  `/var/lib/apt/lists/partial` -- and 8 it had and has not: Docker's
  `/usr/sbin/policy-rc.d`, `/etc/fstab`, `/etc/resolv.conf`, apt's sources
  file and `extended_states`, dselect's `available` and `cmethopt`, and a
  temporary file of debconf's the base image's build had left. No
  translation and no lintian override is in the image: what the extractor
  lays before dpkg runs is held to dpkg's filters first (`apt::filtered`) --
  dpkg leaves a file that is there as it is, and lists it as its package's
  either way, so without that the essential packages' 633 translation files
  and 26 overrides shipped, which the first run of this measurement found.

## The build facility's environment

Before this change, OpenZFS's step, its environment `debian:trixie-slim`
brought up to the archive and given the recipe's packages: 3 min 23 s cold
(environment and compile), and with the recipe's result kept, its share of
the 49.3 s above.

After (Q-400), its environment is a root laid as the image's is, at the lock
list's state, and given the recipe's packages by dpkg, the extractor
resolving them; no OCI image is part of it:

| | Cold | Packages cached, recipe cold | Recipe kept |
| --- | --- | --- | --- |
| The step | 1 min 59 s | 2 min 05 s | 6.4 s |
| Of it, the environment laid and given its packages | 20.8 s | 18.6 s | -- |
| Of it, the compile, sign and package | 98 s | 107 s | -- |

The environment, from the step's start to the source's arrival, as the
build's log times it. The 3 min 23 s before held the base image's upgrade
by apt and apt's own resolution; the compile is the same compile.

## Commands

The sets and their order:

```sh
# The root set: every Essential: yes or Priority: required package of
# trixie, trixie-updates and trixie-security, and their Depends and
# Pre-Depends, the first alternative an index has (a provider of the highest
# Priority); fetched into debian/debs.
python3 -I order.py debian/debs/*.deb > root.order
python3 -I order.py ci-debs/*.deb > ci.order   # the 170 of examples/ci's record
```

`order.py` reads each package's control fields and prints the essential
closure as one line and the rest in `Pre-Depends` levels, a line each.
Each run, in a user namespace of the subordinate range, as root there:

```sh
nice -n 19 unshare --map-auto --map-root-user --mount --pid --fork \
  --propagation private bench-overlay.sh root.order safe ROOT
```

which mounts `overlay -o lowerdir=lower,upperdir=upper,workdir=work,\
userxattr,volatile,index=off,redirect_dir=nofollow,metacopy=off` at `ROOT`
(`bench-inner.sh` is the same without it), copies the packages into
`ROOT/var/cache/atomos/packages`, `sha256sum`s them, lays the essential
ones with `dpkg-deb --fsys-tarfile | tar -x -p --keep-directory-symlink`,
writes an empty `var/lib/dpkg/status`, binds `/dev` and mounts `/proc`, and
runs in `chroot ROOT env -i PATH=/usr/sbin:/usr/bin
DEBIAN_FRONTEND=noninteractive INITRD=No LC_ALL=C`:

```sh
dpkg --install --force-depends <essential...>
dpkg --install <batch 1...>          # and each batch after it
dpkg --audit                         # empty: every package installed
```

`split` runs `dpkg --unpack`, `dpkg --configure --pending --no-triggers`
and `dpkg --triggers-only --pending` in their place; `parallel` and
`serial` run `dpkg-deb --fsys-tarfile <deb> | tar -x` through `xargs -P16`
and `-P1`. Each phase is timed by bash's `time` (`%R %U %S`). The scripts
are in the measurement's working directory of 2026-12-13 and reproduced in
full by the description above.
