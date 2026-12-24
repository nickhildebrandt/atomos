# 0091 -- The cache kept by reachability: roots, leases, and two optional caps

**Date:** 2026-12-15 · **Status:** accepted 2026-12-15, by the owner's
requirement (Q-455), the review's points settled by the coordinator the same
day; built 2026-12-15 on `feat/cache-collection`, the QEMU-booted acceptance
waiting for stage 3 · **Supersedes:** Q-213's fifty
gibibytes by default and "never a field of a configuration"; the size bound of
§13 · **Paragraphs:** §5, §13

**Amended 2026-12-22, by the coordinator** -- not by the owner, on the
review of the warmsteps lane, as following from this decision's own
principle ([measurement 0204](../measurements/0204-a-warm-build-collected-once-a-command.md),
roadmap M15.88). Reachability stays the rule, and both caps stay optional.

1. "The end of every build" is the end of every **command** that builds:
   `atomos build`, `atomos test` and `atomos lock update` of a project build
   its machines one after another, and `atomos install` and `atomos
   publish` one. The command collects once, when it ends -- whether its
   builds went through or not, as nothing of it runs any more, and a
   collection never hides the command's own error or its exit status --
   and, where a cap is set, makes room once, as its first build opens the
   cache. Never between two of its builds; and a command refused before
   any build opened the cache leaves it as it was. *Why:* a collection after the
   first machine took what only a later one reaches where that one's root
   is dead -- its record gone, as in a fresh checkout, or written anew by a
   build into another cache -- and older than the hour: the office's file
   server then ran 19 of its 21 steps again, warm. What a command's later
   machines are about to ask for is what this decision says a collection
   never takes: what a running build is likely to want.
2. **One lease covers every machine the command is about to build**, taken
   as its first build opens the cache, before any collection: a command of a
   project's machines holds a lease that names the project, and while it is
   held every root of that project is wanted, dead or not, wherever its
   checkout was -- a root says its project by the project's file and by the
   name the file gives it. *Why:* with a cap set, the room made before the
   first machine took everything no live root reached, which after a fresh
   checkout older than the hour is the whole project; and a collection of
   another command on the same cache, between two of this command's
   machines, took the later one's entries the same way. One lease closes
   both. The name, not the file, as the checkout's place is not the project:
   a CI's job checks it out wherever it runs. Two projects of one name hold
   each other's roots while either is built, and no longer -- the lease goes
   before the command's own collection, which takes the roots of checkouts
   that are gone.

## Context

Until now the cache kept fifty gibibytes, all of it together, and threw away
what had gone longest unused (Q-213, [measurement
0072](../measurements/0072-a-cache-of-fifty-gibibytes.md)). That bounds the
disk and nothing else. It throws away the root filesystem every image needs
because it was laid a week ago, and keeps a package no image has named since,
as long as the cache is under its number. It knew three places -- the steps,
the blobs and Debian's packages -- and let the others grow: the recipes, the
scan's feeds, the images made for tests. And on a build machine with a
smaller disk somebody has to find a number, which is the tool's knowledge,
not the operator's.

The owner's requirement (2026-12-15): the cache never grows without bound.
What any image, project or record still uses stays; what no image uses any
more goes -- a package that left every image, a superseded version, a step
whose inputs changed -- whatever kind of entry it is. As Nix collects what
its roots do not reach, Bazel's disk cache and apt's autoclean bound theirs.
A project may set a size; without one, reachability alone decides. Pruning
happens during builds at favourable moments, never by a timer, and never
touches what a running build holds; a long-running build service is bounded
the same way.

## Decision

**A build's record is its root.** Every read and every write of the cache is
noted (`atomos_cache::usage`): a step's result kept or served, a recipe, a
blob, every package handed to a step, the scan's feeds, the image a test
boots. A build registers all of it as the root of the record it is about to
write, `<cache>/roots/<FNV-1a-128 of the anchor and the record's digest>`,
naming the record's path, the SHA-256 of its bytes, the project it is of, and
the references, one `place name` per line -- **before** the record is put in
place, so that a build killed between the two leaves the record before it
with its root. A step served from the cache brings the references it had
when it ran, kept beside its result, so a build of nothing but hits still
reaches what it is made of: Nix's references, without scanning the bytes for
them. A record kept is a build that can be made again
([`--from-record`](../../manual/src/concepts/building-from-a-record.md)); what was let go of it is
fetched from snapshot.debian.org again.

**A record is known by its bytes.** A root lives while a file of the
record's bytes is at the record's path: a record touched, copied back from a
backup or checked out again keeps its root, and one written anew by the next
build of that name, or deleted, ends it -- the next build's root, registered
beside it, lives instead. Where the system's word for the file -- device,
inode, length, modification time to the nanosecond -- is what it was when its
bytes were last read, they are not read again; where it changed and the bytes
did not, the root is written again with what the system says now. A record
moved or archived is registered where it is now with **`atomos cache keep
<record>`**, which finds the root of a record of the same bytes and keeps
what it reaches for the copy too.

**A scan's report is a root of its own.** A fetch's feeds are the named root
`scan`, which the next fetch replaces. A reproduction (`--feeds <report>`) is
rooted at the report, one root a report: NVD's and OSV's feeds cannot be
fetched again as they were, and no fetch ends a kept report's root. A report a
fetch wrote is kept with `atomos cache keep <report>`, by the feeds it names.

**A running build holds what it uses.** It takes a lease, `<cache>/leases/<pid>-<n>`,
locked by `flock(2)` for as long as it runs and naming its record: a
collection keeps everything used since the oldest live lease began, less a
minute for a clock that steps back, and whatever the roots of a leased record
reach. A lease whose process died is unlocked by the kernel and taken away.
`atomos test` leases the cache while it finds or makes the image it boots.

**A cache is one account's, on a disk of the machine's own.** A lease is
refused, with its cause and its remedy, on a cache whose filesystem
`statfs(2)` does not name as a local one -- ext4, XFS, Btrfs, ZFS, tmpfs,
F2FS, bcachefs, overlayfs, ramfs, JFS, ReiserFS -- because the lease relies
on the kernel's own `flock(2)`: NFS emulates it with locks of the process, and
a collection in the build's own process would find the build's lease free.
And it is refused on a cache whose directory the running account does not
own: marking an entry used is setting its time, which only its owner may. A
build service builds as an account of its own. An entry that cannot be
marked is an error, never served unmarked.

**Last use is the modification time**, set when an entry is served: a mount
with `noatime` keeps it, and finding it is the `stat(2)` a walk makes anyway.

**What nothing reaches goes an hour after its last use.** The grace is for
what is in no record yet -- a failed build tried again, a program that writes
without a lease.

**Two caps, each of its own, both optional.** The **build machine's**, its
operator's `--cache-size` or `ATOMOS_CACHE_SIZE`, bounds the whole cache:
past it, after everything unreached, what is reached goes, longest unused
first, whoever's it is. A **project's** `cache.size` (at least a gibibyte)
bounds what that project's roots alone reach, and is met by taking only
that: an entry another project's root, or a root of no project, reaches too
is never taken for it. Neither ever takes what a running build holds, so a
cache can stay above a cap by what the builds running now need, and says
so. A command's summary says what each collection freed and under which cap
(amended 2026-12-22, point 1).

**Collected at moments, never by a timer**: at the end of every command that
builds, of every scan and of `atomos cache collect`, and as a command's
first build begins where a cap is set (amended 2026-12-22). One collection
at a time, by a `flock(2)` on `roots/collecting` taken without waiting: one
that finds another running leaves the cache to it. Before it takes anything
a collection reads the leases again, and each entry is looked at again right
before it is taken: one used since the collection began -- by a build whose
lease came after the leases were read -- stays. A dead root is taken away
under the lock roots are registered under, looked at again there.

**What is taken is an entry, and taking it is one `unlink(2)`**: whole or not
at all, and a reader with it open reads it to its end. Rename-then-delete,
which a tree of files needs, is not needed for one file, and would add a
second state a crash could leave. Only entries are taken -- a store's file
named in hexadecimal under the store's header, a `.deb` in `packages/pool`,
a `.sealed` test image in `tests` -- never through a link, never outside the
places: the prober's cache, whose downloads are links into the cache it lies
in, is walked by neither. A writer's leftover in a staging directory, and a
root's file being written, go after a day. **An entry weighs the blocks it takes**
(`st_blocks`), not its length, and a file linked under two names is weighed
once and freed with its last.

**What lies beside the places is bounded too.** `sandbox/` holds each
running build's working area, and every build clears what a killed one left
there as it begins. `prober/` is the test's prober: its own cache, which its
builds collect as any build does its own, the lock list `prober.atomos.lock`
it is built from (roadmap M15.89), and one set of images each build
replaces. `lock/<digest of the project's path>/<machine>/` holds the images
`atomos lock update` built: a project's own, so that two projects with a
machine of one name never build over each other; a machine that left the
project goes at the next raise, and a project that is gone at the end of the
next build. `test/` holds the files of a test run that failed, kept for a
person: until the same test next passes, or two weeks at most, taken away at
the end of a build or a test, never by a timer.

**`atomos cache show | collect | clean | keep`**: where each place stands,
and every root with whether its anchor is there, what it alone reaches and
whose it is; a collection now; everything no running build holds; a record
or a report kept where it is now.

## Alternatives

- **Size and age alone (as before).** Simple, and wrong in both directions:
  it evicts what every build needs and keeps what none does.
- **A collector on a timer, or a daemon.** A cache nobody builds with needs
  no collection, and a build service needs one per build; a timer is a second
  program to install and to supervise, and the moments a build has are
  better ones -- it knows what it just stopped using.
- **Last access by `atime`.** Most build machines mount with `relatime` or
  `noatime`; the time is not there to read.
- **Roots as symlinks, as Nix's `gcroots/auto`.** A link to the record says
  where it is but not which record: a record written anew under the same name
  would keep an old root alive. The digest in the root file does.
- **A record known by its inode and time.** What the first version did: `mv`,
  `cp -a`, `touch`, a checkout or a restore killed the root, and the closure
  went an hour later. The bytes are what a build can be made again from.
- **One cap, the smaller of the project's and the machine's.** A project
  with a small cap then took other projects' entries in a shared cache: the
  smallest cap among the sharers won. A project's cap is its own.
- **A cache on NFS, with a lease checked by process id and boot id.** A
  second liveness protocol beside the kernel's locks, for a setup a build
  machine does not need; refused with its remedy instead.
- **Reference counting per entry.** One write per entry per build, and a
  count a crash leaves wrong for ever; a walk from the roots is right after
  any crash.
- **A cap by default.** Without one the cache is what the kept records need;
  a number the tool picks is the knowledge the tool does not have (Q-213's
  own reason for making it settable).

## Consequences

- A build machine keeps exactly what its records reach; deleting old records
  is how an operator gives disk back, and `atomos cache clean` gives back all.
- A build service that writes every build to a new output directory keeps
  every record, and so every closure: it deletes the records it no longer
  wants, or writes each build of a machine over the last. `atomos cache show`
  says what each root alone reaches -- what would go with it.
- The fifty gibibytes, `Cache::within`, the per-write counting of measurement
  0018 and the walk per write are gone; the collection walks every place once
  per build -- measurement 0072's quarter of a second for 140 000 entries is
  the order of it -- and reads each record's bytes once, again only where the
  system says it changed.
- The first collection after the upgrade finds no roots: it takes everything
  older than an hour the build did not use, the scan's feeds among them (a
  whole fetch of NVD again), and an older atomos running beside it holds no
  lease. Nothing is translated before 1.0; the guide says so.
- No build service exists yet; when it does, it collects at the end of every
  build as `atomos build` does, and the counts a collection returns are its
  metrics.

## Amendment 2026-12-23: one retained place, the recipes' sources

A place may be **retained** (`Place::retained`): a collection keeps its
entries whatever reaches them, and only `atomos cache clean` takes them,
deliberately (Q-307). It is outside both caps: a cap takes nothing of it
and counts none of it -- otherwise sources past a cap would make every
collection take every step and recipe result and still end over it -- and a
collection says what it retained apart from what it kept. One place is: `sources`, the
pinned sources of the base line's recipes, by their SHA-256 (roadmap M24.2;
debianexit's addendum, item 3). A source is the input a build can least
afford to lose -- a project that takes a release down would leave a pinned
recipe unbuildable -- and the corresponding source of every (L)GPL output a
release publishes. Reachability alone would drop the sources of a release
no record names any more, which is exactly when the license still obliges.
Its size is in [the recipes](../build/recipes.md#the-source-store): a few
gibibytes for one state of the line, tens a year.

A retained source is served as every download is (Q-307): it is pinned by its
digest and held to it at every read, so a build told to be fresh may take it
from the cache -- "fresh" means that nothing a build made is trusted, not that
nothing is kept.

## Amendment 2026-12-24: the base's store, three places one rule

By the owner's order of 2026-12-24 01:38 (D-20261224-0138-5, roadmap
M15.123): the base's one store keeps every file of an artefact in `blobs`,
beside the downloads under the same kind of name, each artefact's
manifest in `manifests`, and the output index in `outputs`. All three are
collected by this decision's rule, unchanged: what a root reaches stays.
A build that finds an artefact recorded and restores none of it marks the
manifest and every file it names used and notes them as reached -- the
references of a store path, as a step's result brings its own -- so that a
build of nothing but recorded actions keeps what the next build restores.
An entry kept compressed begins with a header of its own, and is an entry
as every other is.
