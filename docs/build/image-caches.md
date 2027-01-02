# The caches an image carries

Some programs of an image read what they need out of a cache that another
program made from the image's own files: the loader finds a library through
`/etc/ld.so.cache`, fontconfig a font through its caches, GTK an icon through
its theme's `icon-theme.cache`, `journalctl` explains an entry from the
journal's catalogue. The build makes every one of them in one stage of its
own, *Build the image's caches*, once every file of the image is in -- the
steps run, atomos's own files laid, the package tooling taken out -- over
that finished tree, and lays last the two stamps that tell systemd the
caches are made (roadmap M15.102, M22.390;
[`crates/atomos-engine/src/image_caches`](../../crates/atomos-engine/src/image_caches/mod.rs)).

## Why the build makes them

systemd remakes the linker's cache and the journal's catalogue at a start
where `/etc/.updated` or `/var/.updated` is older than `/usr`, or missing
(`ConditionNeedsUpdate=`, systemd-update-done(8)). Every image's writable
layer starts without them, so every start of every machine ran
`ldconfig.service` and `systemd-journal-catalog-update.service` before
`sysinit.target`: about half a second each, and in 40 of 210 desktop boots
the slowest stretch of the boot began or ended at one of them
([measurement 0208](../measurements/0208-the-desktop-s-time-to-serve.md)).
An image is replaced whole and never changed in place (Q-319), so what a
start would remake is known when the image is built.

And a cache a package's trigger writes names the tree as it stood when that
package was installed: before later packages, before atomos's own files,
and -- for fontconfig's -- deleted again by its own cleaning under the
build's `SOURCE_DATE_EPOCH` ([the build sandbox](sandbox.md)). So every
cache is made over the finished tree, once.

## One maker for each cache

Each cache has one maker, in this order:

1. **The image's own seven cache builders** (CONTRIBUTING §15.18, Q-664,
   D-20261224-1427): `ldconfig`, `fc-cache`, the icon cache's builder,
   `glib-compile-schemas`, `gio-querymodules`, `update-mime-database` and
   `gdk-pixbuf-query-loaders`, each by its path in the image with the
   arguments its type fixes, in the build sandbox under their grant, over
   the tree at the times it ships with. The tree is compared before and
   after: a path none of those that ran declares stops the build, naming
   it. Which builder writes what, and how it runs, is on [the build
   sandbox's page](sandbox.md). The linker's auxiliary cache, which records
   the sandbox's inode numbers, is taken out again; a file or a link in the
   place of its directory, `/var/cache/ldconfig`, stops the build, naming
   it.
2. **The journal's catalogue**, which none of the seven makes, and an
   eighth program would take a new word of the owner's: atomos makes it
   itself, from the files `*.catalog` of `/usr/local/lib/systemd/catalog`
   and `/usr/lib/systemd/catalog` alone, as `journalctl --update-catalog`
   writes it, into `/var/lib/systemd/catalog/database`; none where no file
   gives an entry, and a stale one taken out. It is handed a view of the
   tree that holds those files, each found as the kernel finds it, by the
   image's one walk of its links (`Rootfs::resolve`) -- every directory on
   the way and every link followed -- and nothing else: the same files give
   the same bytes, and a file it does not read cannot change it, the form an
   action of the build's graph takes (roadmap M15.79). A path that goes
   round the image's links refuses the build, naming the path and the
   links, as every other walk of them does. A catalogue file systemd would
   refuse refuses the build, naming the file and the line.
3. **The stamps**, last: `/etc/.updated` and `/var/.updated`, as
   `systemd-update-done` writes them, `TIMESTAMP_NSEC` of `/usr`, the
   image's one time.

The stage comes after *Remove package tooling* because taking the tooling
out removes libraries -- apt's among them -- and so sets off `ldconfig`'s
trigger: the linker's cache made after it names only what the image keeps.
It comes after the audit, whose rules read dpkg's database, which goes with
the tooling; what the builders may write is held by the comparison above,
and the files atomos writes are its own. Every path the stage lays or
changes is then asked the audit's rules that a path answers by itself
(`atomos_engine::audit::laid_after_fits`): nothing world-writable but a
shared temporary directory, no machine identity, no private key, no file
that raises a privilege -- set-user-ID, set-group-ID or file capabilities
-- and every owner and group one the image defines. The rules over the whole image -- a
unit in a packaged one's place, a credential after its giver, a log of its
own -- do not see what the stage lays; the audit reading the inventory's
package list instead of dpkg's database and running once after the caches,
which ends this second entry, is roadmap M15.135. A plan that installs nothing has
no package's cache and no unit the stamps would stop, and no such stage.

The record does not list the caches among what atomos laid ([the
manifest](manifest.md)): they are made from the image's own packages, so
two images of one project hold different caches, where that list holds one
build of every thing an image carries ([decision
0318](../decisions/0318-one-build-for-every-image.md)). The system's root
hash on the record covers them as it covers every file of the system.

## Made once for a tree

A finished tree already built serves its caches: **once** is once for
each tree, not once for each build (roadmap M15.79;
[REQ-BUILD-810](../specification/build.md)). The stage is an action of
the output index ([the cache](cache.md#the-bases-one-store)), keyed by
the content digest of the whole finished tree -- every path, its bytes,
mode, owner, extended attributes and link -- the date the builders are
given, and the epochs of the code that makes the caches and of the build
sandbox. Where a build made the caches of the same tree before, the paths
the stage changed are laid from the cache as a layer, held to its digest,
and none of the seven builders runs, the sandbox is not made, and no
catalogue is written; the tree is the one the stage makes, byte for byte.
Where not, the stage runs as above and what it changed is kept. The
journal's catalogue is made in the stage, and is found with it; so is
what atomos makes itself there next (the hardware database's own writer,
01-hwdbwriter). The policy's compile is not: it is a step of the policy's
module, keyed by the policy alone (05-cilbinary), where a key over the
whole tree would make it again at every change of the tree.

## The phases after the steps

Each phase a build goes through after its steps is kept by a key, or runs
every build for the reason its line says. The times are the office
example's machine on a build VM whose processors were all but idle (its
tasks waited for one under 2.5 % of the time), 2027-01-02: cold, the
flagship's build and the build from its record, each into a cache of its
own (two samples); warm, the flagship's build again in its cache, every
step from it (three samples). Each is the median of its samples, the wall
clock's and the processor's the build's process spent, its threads and
the programs it waited for together.

| Phase | Warm: wall, processor | Cold: wall, processor | Kept, or why it runs every build |
| --- | --- | --- | --- |
| Extract kernel for boot image | 0.005 s, 0.01 s | 0.008 s, 0.02 s | reads the kernel out of the tree: an ingredient of the UKI's assembly, whose key takes its digest |
| Install atomos's programs | 0.017 s, 0.02 s | 0.010 s, 0.01 s | lays the programs this build is handed, an input of its own |
| Install the vault | 0.000 s, 0.00 s | 0.000 s, 0.00 s | lays the vault the project seals for the machine, an input of its own |
| Audit root filesystem for shipping | 0.860 s, 1.78 s | 0.887 s, 1.79 s | the verdict: it reads the clock and the configuration's acknowledgements, and is said by every build |
| Record installed packages | 0.224 s, 0.22 s | 0.238 s, 0.24 s | reads dpkg's database into the record, which no build keeps |
| Remove package tooling | 0.577 s, 0.58 s | 0.606 s, 0.61 s | changes the tree the caches are keyed by; a key of its own waits for the steps' keys to be content keys too (M15.78) |
| Build the image's caches | 0.053 s, 0.56 s | 0.731 s, 1.20 s | kept: found, as above |
| Compress root filesystem | 0.289 s, 0.29 s | 3.008 s, 66.1 s | kept: the pack, the image and its verity partition ([the cache](cache.md#the-bases-one-store)) |
| Assemble initramfs and unified kernel image | 0.779 s, 0.78 s | 0.976 s, 0.97 s | the assembly is kept; the initramfs is written every build, as its digest is the assembly's key, and the PCR policy and both signatures are made every build, as a build keeps no signature (D-20261230-0055-4) |
| Write unified kernel image | 0.022 s, 0.03 s | 0.023 s, 0.02 s | writes the build's files |

The caches' stage, cold, as the table has it (both samples alike): 0.054 s
to the tree's content digest (0.55 s of the processor, every core at
once); 0.015 s to the build sandbox's checks and 0.017 s to writing down
what changed since its last run; 0.63 s to the sandbox's run; and 0.013 s
to the catalogue and the stamps. The run is the sandbox's start and the
builders together, and the build's clock cannot tell them apart: the
sandbox starts in a process of its own, whose processor time is counted
among its programs'. So the run was measured from inside that process, in
the office example's two cold builds, on a build VM whose tasks waited for
a processor 10 to 21 % of the time (2027-01-02; wall clock, then the
processor): it brought the tree on disk up to date with what the steps
changed since its last run, 0.21 to 0.27 s (0.10 to 0.13 s); laid the
times the image ships with on every path, 0.23 to 0.24 s (0.22 to 0.23 s);
fingerprinted the layer below the programs, 0.15 s (0.15 s); mounted their
system, 0.02 to 0.03 s; ran the builders, 0.07 s (their own 0.05 s); and
fingerprinted the layer below again and compared, 0.22 s (0.22 s). On a
quieter VM (4 to 6 %), an empty run of the same sandbox over the same tree,
no builder in it, took 0.44 to 0.60 s, against 0.60 to 0.70 s with the
builders; over an empty tree, as every build checks its sandbox, 0.08 to
0.13 s. The sandbox's start -- nearly all of it walks of the whole tree --
is the stage: the builders are less than a tenth of it.

So the start was made cheaper, for every run of the sandbox: the layer
below is fingerprinted with each name read beside its directory, in the
order the walk meets it, and two fingerprints of a tree that is as it was
are found equal as they are, put in order only to name the first
difference of two that differ; the times are laid with each path's kind
read from its directory. Measured as above, on the quieter VM: the
fingerprint 0.05 to 0.06 s of the processor, the second with its comparison
0.06 s, the times 0.10 to 0.13 s; the builders' run 0.45 to 0.46 s, an
empty one 0.28 to 0.33 s. The start is still most of the run -- the tree
brought up to date, the times, the two fingerprints, each a walk the
builders (§15.18) or the run's guard of the layer below (M15.6) needs --
and what is left of it is roadmap M15.136's. Warm, the stage is the tree's
digest alone and the layer laid, and no sandbox runs. (The desktop's seven
builders, a larger tree: M15.136.)

## Every unit the stamps stop

The stamps stop every unit with `ConditionNeedsUpdate=`, not only those
whose cache the build makes. So the build knows each such unit an image
may hold, with why its work is in the image, and refuses an image that
holds another, before any builder runs and before its work is silently
never done. It reads the units as systemd does: a name in
`/etc/systemd/system` hides the same name in a later directory, a link to
`/dev/null` or an empty file masks a unit, a link is the unit it leads to,
and a key may have blanks around its `=`.

| Unit | Why its work is in the image |
| --- | --- |
| `ldconfig.service` | the image's `ldconfig` makes the linker's cache last in the build, once the package tooling is out |
| `systemd-journal-catalog-update.service` | the build makes the journal's catalogue from the image's catalogue files, after the image's cache builders |
| `systemd-update-done.service` | its two stamps are laid in the build |
| `systemd-hwdb-update.service` | udev's package compiles the hardware database into `/usr/lib/udev/hwdb.bin` as it is installed, and the unit's other conditions are false: the build refuses an image with the unit and without that file, or with `/etc/udev/hwdb.bin` or a file in `/etc/udev/hwdb.d` |
| `systemd-sysusers.service` | every package's maintainer script makes the accounts its `sysusers.d` file names as it is installed: the build refuses an image without a user, group or membership a `sysusers.d` file of it names, read as systemd reads the three directories |

## Claims

Every image claims, on its running machine:

| Claim | What it asks |
| --- | --- |
| `system:caches/not_remade_at_start` | each unit above the image has, and does not mask, weighed its conditions at the start and found them false; one the image leaves out or masks runs at no start |
| `system:caches/linker` | the loader finds the C library through `/etc/ld.so.cache` (`LD_DEBUG=libs`) |
| `system:caches/catalogue` | `journalctl --dump-catalog` reads back a message of atomos's own, `entries-left-out`, by the subject atomos's one writer of the catalogue gave its stanza |
| `system:caches/accounts_made` | `systemd-sysusers --dry-run` would write none of the account files: it has nothing to make |

Each with a breaker: the stamp taken away and the linker's cache made
again as a start would, both put back after; an empty cache; the catalogue
taken away; a `sysusers.d` file naming an account nobody made. The caches
the seven builders make are held on a booted desktop besides: each names
every font, icon, schema, module, type and loader of the tree, its reader
takes it, and a first start builds none of its own (the acceptance test
`caches`).

## How the caches are tested

The phase has unit tests over a stand-in for the build sandbox: the order
of its makers, the builders' grant and date, a builder's refusal, a refusal
before any builder runs. The catalogue's format has unit and property
tests, and an oracle the mechanism stage runs: `journalctl
--update-catalog` writes the same explanations of systemd's own catalogue
files. The fuzz targets `read_journal_catalogue` and `make_image_caches`
read what atomos reads itself ([fuzz](../../fuzz/README.md)).
