---
type: explanation
area: building
---

# The build cache

A build keeps what it has done, so that the next build does not have to do
it again: each step's result, the Debian packages it installed, what a
recipe compiled, the compressed blocks of the image, the images a test
boots. All of it is kept in one cache on the build machine:
`$XDG_CACHE_HOME/atomos`, else `~/.cache/atomos`, unless `--cache` names
another directory. An empty or relative `XDG_CACHE_HOME` or `HOME` counts as
not set, and where neither is set, the build asks for `--cache` rather than
use a directory in the temporary directory, which another user could make
first. A cache that only grows
fills its disk, and a build service runs for months, so atomos keeps its
cache in bounds by itself, at every build, and nobody has to clean it up.

## Reachability, not age

atomos keeps what is still used, however old it is, and takes what is not,
however new. This is the rule of a garbage collector, and the one Nix's
store follows: what is reachable from a root stays, and the rest goes.
Throwing away what has gone longest unused, as a size-bounded cache does,
keeps the wrong things: the root packages every image installs, used once a
week, go before the hundred step results of yesterday's experiment that no
image asks for again.

A **root** is something that still wants entries of the cache, and the
entries it reaches:

- **A build's record.** Every build writes a record beside its image, and
  registers what it read or kept of the cache as the root of that record --
  just before it puts the record in place, so that a build stopped between
  the two leaves the record before it, and its root, as they were. The root
  lives as long as a file of the record's bytes is where the record was
  written. A build of the same image writes the record again, and the root
  of the earlier record dies with it: what the earlier build used and this
  one does not is no longer reached. A record that is deleted leaves its
  root dead.
- **An image a test was made from.** `atomos test` boots an image made from
  the one that ships, kept in the cache; it is reached from the image file
  it was made from, for as long as that file holds what it held.
- **A scan's feeds.** The feeds of the last fetch are one root of their
  own, which every fetch replaces. A scan that reproduces a report roots the
  feeds it took at that report, one root a report, and no fetch ends it, as
  the feeds of NVD and OSV cannot be fetched again as they were.

A record is known by **what it holds**, its SHA-256, not by where on the
disk it is: touched, restored from a backup or checked out again, it is the
same record, and its root stays. atomos reads its bytes once, and again only
when the system says the file changed. A record moved somewhere else is
kept there with `atomos cache keep`, which finds the root of the same bytes
where the record was written.

What a root reaches is noted as it is used, never worked out from what a
build was asked: whatever a build read or kept, of every kind of entry, is
its root. And what a result was made of stays with it. A step served from
the cache does not run, so it reads nothing of what it used when it ran:
the recipe's result it was built from, the packages it installed. Those are
kept beside the step's result and noted again whenever it is served, as Nix
keeps the references of a store path. A build whose every step comes from
the cache still reaches the OpenZFS module compiled for it, and the next
build whose step runs again, for a security update, finds it there.

{{#diagram the-build-cache}}

## When it is collected

At the end of every build, when the build has registered its root, atomos
collects the cache: what no root reaches, and what was not used within the
last hour, goes. It collects whatever became of the build, and a summary
says what the collection freed and what it kept. Where a cap is set, the
cache is also collected as a build begins, to make room before it writes.
A command that builds several machines, such as `atomos build` of a
project, collects once, when it ends, and under a cap makes room once more
as its first build begins: never between two of its machines, and what the
command's earlier builds reached is held until it ends. A collection that
finds another collection running in the same cache leaves the work to it,
and says so. Nothing runs on a timer: a cache
nobody builds with is left as it is, and a build service is collected as
often as it builds. `atomos cache collect` collects it now, and `atomos
cache show` says what each place holds and what the next collection takes.

The hour is a grace. A build that failed leaves results no record reaches
yet; tried again within the hour, it finds them.

## A running build is never robbed

Two builds may share a cache, and one may end while the other runs. The
one that runs has not registered its root yet, so a collection that read
the roots alone would take what it holds. Each build therefore takes a
**lease** before it reads anything: a file in the cache it holds locked
until it ends. While any lease is held, a collection takes nothing that was
used since the oldest of them began, and nothing that the root of a running
build's record reaches, which is what that build most likely asks for
next. The lock is the kernel's: a build that is killed gives it up, and the
next collection finds the lease unlocked and removes it.

A build may also begin while a collection is already taking entries, after
it read the leases. So a collection reads the leases once more before it
takes anything, and looks at each entry again right before it takes it: an
entry used since the collection began stays.

That the lock is the kernel's is why a cache belongs on a disk of the build
machine's own. NFS imitates the lock with one held by the process, and a
collection in the build's own process would find the build's lease free.
atomos asks the system which filesystem the cache is on, and refuses one
whose locks it does not know to be the kernel's -- NFS, FUSE, SMB among
them -- saying to keep the cache on a local disk. And a cache belongs to one
account: marking an entry used is setting its time, which only the file's
owner may, so atomos refuses a cache another account owns. A build service
builds as an account of its own, with a cache of its own.

## Two caps, where they are wanted

Reachability alone decides what the cache keeps, but for one place: the
recipes' pinned sources are retained -- kept whatever reaches them, outside
both caps -- so that a build never needs a project's server again for a
source it has; only `atomos cache clean` takes them. Two caps may be set
beside it, each bounding something different:

- **The build machine's**, by its operator, with `--cache-size` or
  `ATOMOS_CACHE_SIZE`, bounds **the whole cache**. Over it, a collection
  takes what has gone longest unused after what nothing reaches: first what
  is unreached and still within the grace, then what is reached, the longest
  unused first, whichever project's it is.
- **A project's**, in its project file, bounds **what that project's
  records alone reach**. Over it, a collection takes the longest unused of
  those, and nothing else: an entry another project's record reaches too
  stays for it. A project that sets a small cap pays for it with its own
  entries, never with another's in the same cache.

A cap that is not a size is refused, naming where it came from.

```yaml
{{#include ../../listings/building/a-bounded-cache/atomos.project.yaml}}
```

Neither takes what a running build holds, and the build says so when that
leaves the cache over a cap; its summary says what each collection freed,
and under which cap. "Used" means read as well as written: every read marks
the entry, by the time of change of its file, never the time of last
access, which a filesystem mounted `noatime` does not keep.

An entry is weighed by the blocks it takes on the disk, not by its length:
a step's result of a few bytes takes a whole block. A file linked under two
names is weighed once, and taking one of its names frees nothing until the
last is taken.

## Never a half entry, never anything else

An entry is one file, and taking it is one `unlink`, which the system does
whole or not at all. A collection killed at any moment leaves every entry
either whole or gone, and a build that had an entry open reads it to its
end. Every entry is checked against its hash when it is read, so a build
that finds an entry gone or damaged does the work instead: a cache never
fails a build. Nor does it change what a build makes: a build from a full
cache and a build from an empty one make the same image.

A download is held to more than a hash of atomos's own: a Debian package,
a package index, a pinned file, a recipe's source is each kept under the
SHA-256 its signed list or the project's lock list names, and is checked
against it every time it is read -- by `atomos build --fresh` too, which
runs every step again but takes its downloads from the cache. A download
found damaged is thrown away and fetched again, never served. Apart from
the downloads, `--fresh` takes nothing from the cache, no step's result,
no recipe's result and no table read from an index, and it keeps what its
steps make, so that the next build finds them. A file the project's lock
list pins -- DB-IP's month of countries, k3s's release, pinned by `atomos
lock update` -- is taken from this store, so a build needs no publisher's
server for it; only a store that no longer holds it asks the pinned
address again.

A collection takes only entries: in a store, a file named in hexadecimal in
a folder of two hexadecimal characters that begins with the store's own
header; in the packages and test images, a file of its kind whose name does
not start with a dot. It follows no link and takes nothing through one, so a
cache pointed at the wrong directory by mistake takes nothing of it.

## What is kept, and what is not

| Kept | Taken |
| --- | --- |
| Every entry a live root reaches | A package that left every image |
| What a step was made of, while the step's result is reached | A step result whose inputs changed |
| Whatever a running build used since it began | A superseded version of a package |
| Anything used within the last hour, under no cap | The test images of an image built again |
| The feeds a kept scan report names | The feeds a newer fetch replaced |
| Every recipe's pinned source, until `atomos cache clean` | |

A build from a record, `atomos build --from-record`, takes its packages
from the cache where the record's root still reaches them, and from
`snapshot.debian.org` where it does not. A record moved away from where the
build wrote it is no root until `atomos cache keep` is told where it is:
otherwise what only it reached goes, and a build from it fetches its
packages again.

A build service that writes every build to a new output directory keeps
every record, and so every closure. It keeps the cache in bounds by
deleting the records it no longer wants, or by writing each build of a
machine over the last; `atomos cache show` says what each root alone
reaches, which is what would go with it.

## Beside the cache's entries

The cache directory holds more than entries, and each is bounded by its own
rule: each running build's working area, which every build clears of what a
killed build left as it begins; the test's prober, whose own cache its
builds collect; the images `atomos lock update` built, a directory per
project, which go with their machine or their project; and the files of a
test run that failed, kept for a person to read until the same test passes
or two weeks have gone, taken away at the end of a build or a test.

## Related

- [Manage the build cache](../guides/building/manage-the-build-cache.md)
- [Build reproducibly](../guides/building/build-reproducibly.md)
- [Building from a record](building-from-a-record.md)
- [The vulnerability scan](the-vulnerability-scan.md)
