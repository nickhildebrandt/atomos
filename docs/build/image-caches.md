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

1. **The font index**, `/usr/share/fonts/atomos-font-index`
   (`atomos_font_index::PATH`; [its format](../specification/font-index.md),
   roadmap M22.477), which atomos's own programs draw text by in place of
   fontconfig's caches (decision 0393 point 9): atomos makes it itself, by
   the one reader of TrueType and OpenType, `atomos-font`, from the font
   files beneath `/usr/share/fonts` alone -- `.ttf`, `.otf`, `.ttc` and
   `.otc`, by their names' ends in any case, eight directories deep at
   most, each found as the kernel finds it, a link followed only where it
   leads beneath `/usr/share/fonts` -- and the chains of the one table of
   the faces' order (`atomos_font_index::order`); none where the image
   carries no face. It comes first: it reads font files alone, which no
   builder changes, and it lies in the fonts' directory, so that
   `fc-cache` makes fontconfig's cache of that directory with the index
   already in it, and no start finds the cache older than the directory.
   The same files at the same paths give the same bytes. A font file the
   reader refuses, or whose face breaks a rule of the index -- a name
   longer than the index holds, an axis or a coverage out of order --
   stops the build, naming the file (`Error::Font`); faces together past
   the index's bounds -- more faces or chains than it counts -- stop it,
   saying so (`Error::FontIndex`).
2. **The image's own seven cache builders** (CONTRIBUTING §15.18, Q-664,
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
3. **The journal's catalogue**, which none of the seven makes, and an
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
4. **The stamps**, last: `/etc/.updated` and `/var/.updated`, atomos's
   own files, each holding the key line `TIMESTAMP_NSEC=` that
   `systemd-update-done`'s stamps hold, with `/usr`'s time, the image's
   one time; systemd compares the stamps' modification time with
   `/usr`'s, and that is the image's one time too.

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
