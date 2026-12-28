# 0064 -- The package-free image: the package tooling leaves after the inventory

**Date:** 2026-12-13 · **Status:** superseded; accepted 2026-12-13, by voice
(Q-402);
how the tooling is taken out the builder's, from Debian's semantics; what a
package that stays needs kept, and not said, by voice the same day (see
*The owner's answer*); built (M15.29, M15.31) ·
**Paragraphs:** §12a, §12c, §14 ("The build sandbox") · **Superseded by:**
[0300](0300-the-exit-from-debian.md) (2026-12-23: for the base: an image
laid from recipes carries no tooling by construction, effective at stage B5)
· **Amended by:** D-20261224-0545-5 (the owner, 2026-12-24 05:45: old
technology looked for everywhere, speed beside security) and D-20261224-1427
(the owner, 2026-12-24 14:27: the seven cache builders), carried by roadmap
M15.102 on 2026-12-25: point 5, the linker's cache made in the build; and
D-20261227-1526-2 (the owner, 2026-12-27 15:26: systemd's two cache
builders), carried by M15.102 on 2026-12-27

> **Superseded for the base 2026-12-23** by
> [decision 0300](0300-the-exit-from-debian.md) (the owner, voice, 02:06,
> 02:29), effective at stage B5 (roadmap M24.29): an image laid from
> recipes never brings package tooling, a dpkg database, Perl, Python or a
> compiler, so [Q-402](../QUESTIONS.md#settled)'s rule holds by
> construction, and the claim that an image carries no package manager and
> no Perl stays as a positive claim. The tooling's removal described below
> (`atomos_engine::tooling`) serves only the images still built from
> Debian, and goes with the package path at B5.

**Amended 2026-12-25 (D-20261224-0545-5 and D-20261224-1427; roadmap
M15.102, the blocks imagecaches and cachesonce), in point 5 of the
decision:** the linker's cache is no longer a trigger's work no image
keeps. The image's own `ldconfig`, one of the seven cache builders
CONTRIBUTING §15.18 grants the build, makes `/etc/ld.so.cache` again over
the tree once the tooling is out, and the build lays the stamps that keep
`ldconfig.service` from making it at every start ([the image's
caches](../build/image-caches.md)); the stage lets the `ldconfig` trigger
go for that reason, and man-db's index stays the one trigger whose work no
image keeps. Point 5's text stays as the record of 2026-12-13.

**Amended 2026-12-27 (D-20261227-1526-2; roadmap M15.102, the block
cataloguetool):** the cache builders are nine. Beside the seven, the
owner lets systemd's own two run at the build's end, confined and without
a network like them, on the standing condition, as the register records
it, that all of it works properly together: `journalctl
--update-catalog`, which makes the journal's catalogue in place of the
writer atomos had of its own, which goes, and `systemd-hwdb --usr
--strict update`, which compiles udev's hardware database over the
finished tree rather than leaving it as udev's package compiled it when it
was installed.

## Context

Every package of an image is settled at build time: atomos resolves it,
fetches it, has dpkg install it in the sandbox, records it by version and
SHA-256, and the machine is updated by being replaced. Yet every image
carried what installs packages -- apt, `libapt-pkg`, `sqv`, `gpgv`, the
archive keyring, dpkg and its database, debconf, ucf, adduser and the Perl
they bring -- 7.2 to 8.1 MB of each compressed root, held in memory for the
machine's life, and tools on every machine that could change it outside
atomos ([measurement 0090](../measurements/0090-interpreters-and-package-tooling.md)).
Only two things on a running machine used them: `console-setup.service`
compiled the keymap with `ckbcomp`, which is Perl, at every boot, and
atomos's own claims asked `dpkg-query`.

> **Amended 2026-12-24** (recordsconform): that the root was held in
> memory for the machine's life is overtaken by
> [decision 0061](0061-the-system-on-partitions-of-its-own.md) (2026-12-13):
> the system lies on an A/B partition of its own, read through dm-verity,
> and is no longer loaded into memory. The tooling's cost is now that much
> of each slot, and of every update written to one; the reason of the
> paragraph -- tools on every machine that could change it outside atomos
> -- stands unchanged.

## Decision

**A finished image carries no package tooling.** The build's stage *Remove
package tooling* (`atomos_engine::tooling`) runs once the steps have run
and the inventory -- the last reader of dpkg's database -- has recorded what
was installed, and before the tree is packed. It works from dpkg's own
records, read before dpkg goes, and by Debian's semantics; what it cannot
do as dpkg would, it refuses, naming why, rather than working around:

1. **dpkg must have nothing left to do.** A package not installed, a
   trigger pending or awaited, an activation not yet recorded, a journal
   entry: the build stops.
2. **What goes is decided per image from the packages' relations**, not
   from a list of files: the tooling's roots, the Priority `optional`
   packages only they want (apt's `autoremove` semantics: `Pre-Depends`,
   `Depends`, `Recommends`, `Suggests`), and Perl -- `perl-base` and the
   modules of the `perl` section that depend on it -- unless a package that
   stays needs full Perl. debconf, ucf and adduser are what maintainer
   scripts call, and they have all run.
3. **What a package that stays needs, stays.** A package that stays and
   depends on dpkg, apt, `sqv`, `gpgv` or the keyring, or a step that asks
   for one by name, keeps the whole of the tooling -- dpkg's database then
   stays true to the image. Nothing is said of it; the build record's
   `tooling` names each package that stayed and what kept it
   ([the manifest](../build/manifest.md#what-it-says)).
4. **Each package goes by its own file list**, through merged `/usr`'s
   links; a path a kept package ships stays, a diverted path goes from where
   it was moved, a hard-linked file keeps its other names, each package's
   `copyright` stays, and directories go only empty. The tooling's state
   directories go with their packages.
5. **What only a script or a trigger could set right is refused**: a
   diversion a removed package holds, an alternative chosen among its
   files, a trigger of a package that stays whose work the image keeps.
   `ldconfig`'s cache, which `ldconfig.service` rebuilds at boot, and
   man-db's index, which the package module empties, are the two whose work
   no image keeps.
6. **The image's list of its packages** is written from the record to
   `/usr/lib/atomos/packages`, in dpkg's own three fields per paragraph.
   Every claim that asked dpkg asks the list; `packages:tooling_absent`
   holds every image to having no tool of the tooling the list does not
   name.
7. **A program that stays keeps its interpreter.** Debian policy lets a
   package rely on an Essential package without declaring it, so a program
   whose `#!` names `/usr/bin/perl` depends on `perl-base` whatever its
   package's relations say: the package that ships the interpreter stays,
   as for any dependency, and the record names the program that kept it.
8. **A program a unit runs keeps what it needs**: the program itself and
   every file it sources by its path, as `make-ssl-cert` sources debconf's
   `confmodule` -- the owner's "whatever is really needed stays" applied to
   what the machine runs. Found by stage 3 (2026-12-13): the snakeoil unit
   ran `make-ssl-cert`, which stopped at its first line once debconf was
   gone; the unit then made the pair with OpenSSL. *(Amended 2026-12-14,
   the cryptography standard of 2026-12-13: the unit is gone, and no
   machine makes a snakeoil pair at all -- see
   [apt](../modules/apt.md#what-a-package-makes-for-one-machine).)*

**The keymap is compiled once, at build time** (M15.31). The `keyboard`
module's drop-in has `console-setup.service` run the cached script the
package's own `postinst` wrote; `system:keyboard/compiled_once` asks that no
boot compiled it again, and testd's `system:keyboard/live` compares the
console with that compiled keymap instead of running `ckbcomp`.

## The owner's answer

Asked whether an image whose packages need the tooling should keep it with a
notice, be refused, or lose it regardless (by voice, 2026-12-13): **tooling
that a package of the image needs stays, decided strictly by Debian's hard
dependencies -- and with no warning and no notice: if a dependency needs it,
it belongs in the image. Otherwise, best effort, as minimal as possible.**
What stayed and which dependency kept it is traced in the build record, not
said in the build's output.

And the same day, of a program whose interpreter would go: Debian policy
lets any package rely on what is Essential without declaring it, so a kept
program whose `#!` names `perl-base`'s Perl depends on it under Debian's
semantics, and taking Perl out would break it. **Whatever is really needed
stays, silently, with no special cases.** The notice that named such
programs (`interpreter-gone`) went; the interpreter's package stays as a
dependency's would, and the record names the program and its first line.

## What is built

The stage and its refusals in `crates/atomos-engine/src/tooling.rs`,
tested against status files, lists and trees of the tests' own; the list,
the re-pointed claims and `packages:tooling_absent` in
`crates/atomos-config/src/expectations`; the keymap drop-in in
`crates/atomos-modules/src/keyboard.rs`. On `examples/ci` the stage takes
out eight packages and 1,510 paths, and keeps `perl-base` for sixteen
programs that run it: the root 6,483,968 bytes smaller, 3.4 %
([measurement 0093](../measurements/0093-the-package-free-image.md)).

## Alternatives

- **Removing the tooling with dpkg itself** (`dpkg --purge` of each, dpkg
  last): runs the packages' `prerm` and `postrm`, which call debconf, ucf
  and `deb-systemd-helper` -- the very tooling going -- and dpkg cannot
  remove itself. Rejected: the result is the same set of paths, reached by
  scripts that need what is being taken out.
- **A list of paths to delete**, kept by atomos: what goes would no longer
  follow what Debian ships, and a new release would leave a file or take
  one too many without anybody seeing it. Rejected: the packages' own lists
  are the truth.
- **Refusing an image whose packages need the tooling**, or **removing it
  regardless**: the first makes a build machine impossible to describe,
  the second leaves a package broken without a word. Rejected by the
  owner, for keeping what a dependency needs.
- **A notice for what stayed**: what a dependency needs is a part of the
  image, and a notice for it would be said of every build machine for
  nothing to do. Rejected by the owner; the record keeps it.

## Consequences

- No image can install, remove or reconfigure a package on the machine;
  an image changes by being built again.
- The record and the SBOM still name every package dpkg installed, the
  tooling among them: the record is the lock list `--from-record` lays the
  same root from.
- A package whose maintainer scripts would have to run at removal is not
  removed by hand: the build stops and names it.
- Perl stays wherever a package or a program that stays needs it -- in
  practice every image, since `openssl`'s `c_rehash` is a Perl program
  whose package does not declare Perl. What goes is the rest of the
  tooling.
