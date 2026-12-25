# The caches an image carries

Some programs of an image read what they need out of a cache that another
program made from the image's own files: the loader finds a library through
`/etc/ld.so.cache`, `journalctl` explains an entry from the journal's
catalogue, GTK finds an icon through its theme's `icon-theme.cache`. The build
makes each of them once every file of the image is in -- the package tooling
taken out, the atomos Desktop laid -- from that finished tree, and lays the
two stamps that tell systemd the caches are made (roadmap M15.102;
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

And GTK takes a theme's cache in place of its directories wherever the
cache is no older than the theme's directory. Every file of an image has
the same time, so a cache Debian's trigger wrote before the atomos Desktop
laid its icons hid them all; the build used to take the `hicolor` cache
away. It now makes every theme's cache after the desktop is laid.

## What is made, and from what

Each cache is made by atomos's own Rust, as the trust module writes the
bundle of roots (CONTRIBUTING §3: a build runs no program), and each from
its own input files alone: it is handed a view of the tree that holds those
files, each found as the kernel finds it -- every directory on the way and
every link followed -- and nothing else. The same files give the same
bytes, and a file a cache does not read cannot change it: the form an
action of the build's graph takes (roadmap M15.79). Made from the finished
tree rather than from dpkg's list of triggers, a cache is made the same way
for an image built without dpkg (decision 0300).

| File | Made from | As |
| --- | --- | --- |
| `/etc/ld.so.cache` | `/etc/ld.so.conf` and what it includes, its directories and the loader's own four, each library by its soname | glibc's `ldconfig -X`: format 1.1, in the order the loader's binary search takes it |
| `/var/lib/systemd/catalog/database` | the files `*.catalog` of `/usr/local/lib/systemd/catalog` and `/usr/lib/systemd/catalog` | `journalctl --update-catalog`; none where no file gives an entry |
| `/usr/share/icons/<theme>/icon-theme.cache` | each directory of the theme, at any depth, where the theme holds an `index.theme`, found through any link as GTK's tool finds it | `gtk-update-icon-cache`: the index alone, no image's pixels; none for a theme without an icon |
| `/etc/.updated`, `/var/.updated` | -- | `systemd-update-done`: `TIMESTAMP_NSEC` of `/usr`, the image's one time |

What a cache cannot be made from refuses the build, naming the file: a
line of the linker's configuration it does not read (`hwcap`, a libc5
type, a pattern in a directory's name), a library directory with a
`glibc-hwcaps` subdirectory, whose builds the cache's extension names and
this cache does not write yet, a 32-bit library, and a catalogue file
systemd would refuse.

The build makes them in a stage of its own, *Make the image's caches*,
after *Remove package tooling*. The record does not list them among what
atomos laid ([the manifest](manifest.md)): they are made from the image's
own packages, so two images of one project hold different caches, where
that list holds one build of every thing an image carries ([decision
0318](../decisions/0318-one-build-for-every-image.md)). The system's root
hash on the record covers them as it covers every file of the system.

## Every unit the stamps stop

The stamps stop every unit with `ConditionNeedsUpdate=`, not only those
whose cache the build makes. So the build knows each such unit an image
may hold, with why its work is in the image, and refuses an image that
holds another before its work is silently never done. It reads the units
as systemd does: a name in `/etc/systemd/system` hides the same name in a
later directory, a link to `/dev/null` or an empty file masks a unit, a
link is the unit it leads to, and a key may have blanks around its `=`.

| Unit | Why its work is in the image |
| --- | --- |
| `ldconfig.service` | the linker's cache is made in the build |
| `systemd-journal-catalog-update.service` | the journal's catalogue is made in the build |
| `systemd-update-done.service` | its two stamps are laid in the build |
| `systemd-hwdb-update.service` | udev's package compiles the hardware database into `/usr/lib/udev/hwdb.bin` as it is installed, and the unit's other conditions are false: the build refuses an image with the unit and without that file, or with `/etc/udev/hwdb.bin` or a file in `/etc/udev/hwdb.d` |
| `systemd-sysusers.service` | every package's maintainer script makes the accounts its `sysusers.d` file names as it is installed: the build refuses an image without a user, group or membership a `sysusers.d` file of it names, read as systemd reads the three directories |

## Claims

Every image claims, on its running machine:

| Claim | What it asks |
| --- | --- |
| `system:caches/not_remade_at_start` | each unit above the image has, and does not mask, weighed its conditions at the start and found them false; one the image leaves out or masks runs at no start |
| `system:caches/linker` | the loader finds the C library through `/etc/ld.so.cache` (`LD_DEBUG=libs`) |
| `system:caches/catalogue` | `journalctl --list-catalog` reads the core dump's message from the catalogue |
| `system:caches/accounts_made` | `systemd-sysusers --dry-run` would write none of the account files: it has nothing to make |

Each with a breaker: the stamp taken away and the linker's cache made
again as a start would, both put back after; an empty cache; the catalogue taken away; a
`sysusers.d` file naming an account nobody made.

## How the caches are tested

Each format has unit tests, the linker's and the catalogue's property
tests too, and an oracle the mechanism stage
runs: `ldconfig -X -r` over a root of the build machine's own libraries
caches the same libraries by the same names in the same order;
`journalctl --update-catalog` writes the same explanations of systemd's own
catalogue files; `gtk4-update-icon-cache --validate` holds the cache valid,
and the cache GTK makes of the same theme names the same icons in the same
directories. The fuzz targets `read_journal_catalogue`, `make_image_caches`
and `read_elf` read what the caches are made from
([fuzz](../../fuzz/README.md)).
