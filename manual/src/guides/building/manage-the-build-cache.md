---
type: how-to
area: building
listing: building/a-bounded-cache
---

# Manage the build cache

Find the cache, see what it keeps and why, bound its size, keep a record you
moved, and collect or clean it now. Every build keeps the cache in bounds by
itself, so none of this is needed for that: it is for looking, for a tighter
bound, and for handing the disk back.

## Before you begin

- atomos on the build machine, and the cache it builds with: `~/.cache/atomos`,
  or `$XDG_CACHE_HOME/atomos`, or the directory you give `--cache`. It is on
  a disk of the machine's own -- ext4, XFS, Btrfs, ZFS or tmpfs, never NFS or
  a FUSE filesystem -- and belongs to the account that builds: atomos
  refuses any other, and says why. A build service builds as an account of
  its own, with a cache of its own.
- What the cache keeps, and why, is explained in [the build
  cache](../../concepts/the-build-cache.md).

## See what the cache holds

`atomos cache show` says what each place of the cache holds, which roots
reach it, and how many builds are running in it. It changes nothing. Here it
looks at a cache nothing has been built in yet:

```console
$ atomos cache show --cache cache
┌─ Cache ──────────────────────────────────────────────────────────────────────────────────────────┐
│ Cache           [..]                                                                             │
│ Holds           0 B                                                                              │
│ Running builds  none                                                                             │
├─ Places ─────────────────────────────────────────────────────────────────────────────────────────┤
│ steps          nothing kept, nothing used lately, nothing the next collection takes              │
│ blobs          nothing kept, nothing used lately, nothing the next collection takes              │
│ recipes        nothing kept, nothing used lately, nothing the next collection takes              │
│ scan           nothing kept, nothing used lately, nothing the next collection takes              │
│ packages/pool  nothing kept, nothing used lately, nothing the next collection takes              │
│ tests          nothing kept, nothing used lately, nothing the next collection takes              │
│ sources        nothing kept, nothing used lately, nothing the next collection takes              │
│ manifests      nothing kept, nothing used lately, nothing the next collection takes              │
│ outputs        nothing kept, nothing used lately, nothing the next collection takes              │
├─ Roots ──────────────────────────────────────────────────────────────────────────────────────────┤
│ none  nothing reached: every entry goes an hour after its last use                               │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

On a build machine each place says how much is **kept**, because a root
reaches it or a running build holds it; how much was **used lately**, within
the hour, and is kept for that; and what **the next collection takes**.
Each root is a record a build wrote, with how many entries it reaches, how
many of them it alone reaches and what they take -- what would go with it --
the project it is of, and `gone` where the record is no longer there or holds
something else: the next collection takes the root away.

## Bound the cache's size

Without a bound the cache is exactly what the kept records need. Two bounds
may be set, each on something else.

To bound what **this project's** builds alone use, write it in the project
file:

```yaml
{{#include ../../../listings/building/a-bounded-cache/atomos.project.yaml}}
```

Past it, the longest unused of what only this project's records reach goes,
and nothing another project's records reach as well: a project's bound
never takes from another project sharing the cache.

To bound **the whole cache**, for every project built on the machine, give
the build `--cache-size 80GiB` or set `ATOMOS_CACHE_SIZE=80GiB`. Past it,
after everything nothing reaches, what has gone longest unused goes,
whichever project's it is. A size is at least a gibibyte.

Under a bound, a build collects at its start as well as at its end. What a
running build holds is never taken, so the build's summary says when the
cache stays over a bound for that, and what each bound took.

## Keep a record you moved

The cache knows a record by its bytes, so a record whose time you change, or
that you restore from a backup or check out again, keeps what it was built
from. A record you move or archive elsewhere does not: its root is where
the build wrote it. Tell the cache where it is now, before the next build
collects it: `atomos cache keep archive/gw.manifest.json` for a record moved
to `archive/`.

Or copy it first and keep the copy, then delete the original. The same
keeps the feeds of a scan's report, the file `atomos scan --json` wrote, for
as long as the report is there, as the feeds of NVD and OSV cannot be
fetched again as they were. A scan that reproduces a report keeps its feeds by
itself.

## Give disk space back

Delete the records you no longer need, the `<name>.manifest.json` files a
build writes beside its image: their roots end, and the next collection
takes what only they reached. A build service that writes every build to a
new directory keeps every record, and so every closure, until it deletes
them. To collect now, without waiting for a build:

```console
$ atomos cache prune
┌─ Cache pruned ─[..]
│ Cache   [..]/.cache/atomos [..]
│ Pruned  nothing freed; 0 B kept [..]
└─[..]
```

It names the cache it collected and what that freed and kept -- here a
cache no build has filled yet.

`--cache-size` collects down to a size, for this once. To empty the cache of
everything no running build holds:

```console
$ atomos cache clean
┌─ Cache cleaned ─[..]
│ Cache   [..]/.cache/atomos [..]
│ Pruned  nothing freed; 0 B kept [..]
└─[..]
```

The next build then fetches and builds everything again.

## After upgrading to this atomos

The first build after the upgrade finds no roots, as no earlier atomos
registered any: its collection takes everything older than an hour that the
build did not use itself -- other projects' results, and the scan's feeds,
which the next scan fetches again whole, NVD's among them. Build each
project once, and scan once, to register their roots. An earlier atomos
building in the same cache at the same time holds no lease, so let it
finish first. atomos translates nothing an earlier version left before 1.0.

The files of failed test runs, under `test/` in the cache, are kept until the
same test passes or two weeks have gone; those an earlier atomos left are
older than that soon enough.

## Verify

Every build's summary has a `Cache` row that says what its collection freed
and what it kept, and under a bound which bound took what and whether the
cache is under it.
`atomos cache show` afterwards says what each place holds now.

## Related

- [The build cache](../../concepts/the-build-cache.md) -- why atomos keeps
  what it keeps
- [Troubleshoot a build](troubleshoot-a-build.md)

<!-- @generated in part by `cargo xtask build golden --package atomos-cli --test manual`: the output of each transcript above that its test runs, written from what the program printed; the rest is written by hand. -->
