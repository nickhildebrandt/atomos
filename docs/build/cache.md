# The cache

What a build has already done, kept so it does not have to do it again.

## What is stored

**One layer per step**: the paths that step touched, and what it left at each
of them. Not the whole image — a step that writes `/etc/hostname` stores one
file, not a root filesystem — and not a diff computed by comparing before and
after, which would mean holding two copies of a Debian tree to find out that
one file changed. The image records where it was written, and that record is
the layer.

A layer says what a tar cannot: **a path that is not there any more**. Container
images answer that with whiteout files, a convention layered on a format with
no word for removal; this format has one, because it is read and written by one
program and can afford to say what it means.

Every field is length-prefixed and every entry is in path order, so the same
change is the same bytes ([§13](../../CONTRIBUTING.md)).

## What it is stored under

The step's [key](plan.md#the-cache-key), which covers the key before it, the
module's epoch, the step's inputs and what the step read. So an entry is only
ever served to a step that would have produced it.

The **epoch is computed, not maintained**: at compile time, from the module's
own source, every module in the standard library it calls, the crates
underneath and the package version. So a change to a base module invalidates
every module that calls it — `apt` gaining one line re-runs sixteen of the
office gateway's eighteen steps: the first one that installs a package, and
every step after it, because each key covers its parent's. The two before it
are served from the cache. And a release never serves a cache from another
release. The
number used to be raised by hand, and the one time it was forgotten the build
served an image with the defect the change had just fixed.

**And on the code that ran it.** A module's epoch sees the module's source and
the crates it is built on, not the engine that runs a step: the sandbox a package
step runs in, what goes into it and what comes back out, and how a step's result
is written down. A change there changes what every package step produces — the
setuid bits a tree once lost on the way back out of the sandbox were such a
change — so that source gets an epoch of its own, computed the same way, and it
is part of **where** every result is kept. Changing it runs every step once.

**And on the base image it was built on.** A key covers what the configuration
says and nothing about the base image — the plan is derived before the registry
is asked, so that `atomos validate --plan` needs no network. The manifest's
digest goes into **where** the result is kept instead: the file is named by the
digest and the key together ([Q-078](../QUESTIONS.md)). When Debian rebuilds
`trixie-slim`, every step runs again, rather than laying what apt did on the old
image over the new one; the keys a plan prints stay what they were. The epoch of
the code that folds the image's layers into one tree goes in beside the digest:
the same manifest folded by changed code is another tree, and a step's result is
only ever served on the tree it was made on. A cache the
build did not tell its base keeps nothing and serves nothing, and says so in the
build report — forgetting it fails towards doing the work.

**And, from the first step that installs packages, on the state of the
archive** ([Q-079](../QUESTIONS.md), [§13](../../CONTRIBUTING.md)). A step that
installs packages and was kept yesterday would otherwise be served today, apt
would never be asked, and this morning's security update would never arrive. So
the module that installs packages says what to ask — the `InRelease` of the
image's release, its updates and its security suite, and the keyring the base
image ships — and the engine fetches each, **checks its signature against that
keyring** ([decision 0024](../decisions/0024-a-verifier-of-our-own.md)), refuses
one past its `Valid-Until` or dated in the future, and makes a digest of the
hashes it names for every component's package index. The results of the first
package step and of every step after it are kept under that state as well. When the archive
changes, those steps run again; the ones before the first package step do not,
and apt, once it runs, decides everything else. In every image the first
package step is the [apt module's own](../modules/apt.md): the base image's
packages upgraded to the versions the verified indexes name, before anything
else is installed ([Q-284](../QUESTIONS.md)) -- so a build at the same state
takes the upgrade from the cache with the rest, and a new state upgrades again
before it installs again.

**For a machine of a project the state is the lock list's** (stage 2 of
[the packages](packages.md#the-projects-lock-list)): the archive is still
asked, and where it has moved on, the build takes the state its lock list
names from snapshot.debian.org and keys its steps under that. An identical
lock list is identical inputs; a security update reaches the image when
`atomos lock update` raises the lock list, and the build says
[`lock-behind-archive`](../warnings/lock-behind-archive.md) until then.

Asked only when a step installs packages. When it cannot be answered, the last
checked answer stands in and the build **says so as its last line**, with the
date of that answer; when there never was one, those steps neither come from the
cache nor go into it, and none of them can run: apt reaches no network
([decision 0034](../decisions/0034-apt-reaches-no-network.md)), and there is no
verified index to fetch its packages from.

**That is what runs today, and it changes with the lock list**
([decision 0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md),
Q-372, roadmap M15.21-M15.22). A build will no longer ask the archive what is
current: the lock list names every package with its version, its SHA-256 and
the archive's state, and that state is what the package steps are kept
under. What is current is decided once a day, when atomos checks
trixie-security and raises the list if something is new (Q-390) -- never
during a build. apt leaves with it: atomos's own extractor fetches what the
list names, and dpkg installs. And what a build takes from the shared
package cache becomes its own copy -- a clone where the filesystem can make
one, a copy where it cannot, **never a hard link**, since a maintainer
script of one build could otherwise change a package file another
project's build is installing at the same time.

**What was read of the indexes is kept too**, under each index's hash: each
package's name, version, architecture, checksum and file
([decision 0025](../decisions/0025-each-package-checksummed-and-an-sbom.md)) —
fetched and unpacked once per change of the archive. The answer that is kept for
a build that cannot ask names its indexes, so such a build still records each
package's checksum, checks every name a step installs (Q-090), and has the
rescue shell, which is **kept as well**, under its package's hash (Q-094).

A file whose signature does not hold is no answer — the same as one that never
came — and so is one a mirror serves past the moment the archive said it would
stop standing: that is how a security update is kept from a machine without a
signature being touched.

That chain is what makes a hit safe in the middle of a build: whether the image
reached this state by being restored or by doing the work, it is the same
state. Hits and misses interleave without ceremony — with one exception. A step
that installs packages and runs rather than coming from the cache — its result
made room for, or never kept — ran against the archive as it is now, so the
tree after it is not the one the later results were made on. From that step on,
nothing comes from the cache: a later result is what its step changed on the
old tree, and laid over the new one it would mix the two, an old package
database over new files. A test evicts one such result and checks that the step
after it runs too.

### A recipe's result, under a key of its own

What the build facility builds ([decision 0056](../decisions/0056-the-build-sandbox-a-central-facility.md))
is kept as a layer too, in a store of its own, `recipes/` -- under a key
that is not the chain's: the recipe's own inputs, and nothing else. For
OpenZFS ([the zfs module](../modules/zfs.md)) that is the module's epoch, the
release and its SHA-256, the kernel's release, and every package of the build
environment by name, version, architecture and checksum. So a step whose own
key changed -- an earlier step's result, the archive's state, the db key it
signs with -- runs again and still takes the module from the store: what was
compiled once for a kernel is compiled once, whoever signs it and whatever
else changed in the image. The step's own result is kept under the db
certificate's digest as well, or under "unsigned" for a build without one:
never served to a build that signs otherwise.

Nothing of one machine is in such a key, so one `recipes/` can serve many
builds: the acceptance tests link theirs to one directory under `target/`,
as they do the downloads, and the first test that builds a pool compiles
OpenZFS for all. Two builds that keep the same key at once each write aside
and rename into place; what is found is the one or the other, whole, and
checked against its seal.

## And the image it was packed into

Packing the tree is most of a warm build — compressing 240 MB at zstd level 15
again, block by block ([measurement 0013](../measurements/0013-packing-the-image.md)).
So the compressed blocks are kept too, each under the hash of what it holds, the
compressor's description (libzstd's version and the level) and a number computed
from the source of the compressor that calls libzstd, sealed like every other
entry. A block whose bytes are the same is found rather than
compressed; a changed file is a changed block and nothing else moves; and the
image is byte for byte what a cold build writes, because a block another libzstd
made has another name. A build told to be fresh compresses everything and keeps
it ([Q-028](../QUESTIONS.md)).

## A cache never fails a build

Every way of not having something is the same answer — **a miss**:

| | |
| --- | --- |
| A key that was never stored | The normal case |
| An entry a crash left behind | Entries are written to a temporary file and renamed, so nobody reads one being written. They are not synced to the disk first, so a crash can leave one whose bytes did not all arrive: one cut short fails the length below, and any other fails the hash ([measurement 0018](../measurements/0018-a-walk-per-write.md)) |
| An entry from a version that wrote layers differently | The magic at the front says which version wrote it |
| An entry whose length does not match what is there | A promise about what follows that the file does not keep |
| An entry that does not match the hash noted for it | Every entry carries the hash atomos noted when it kept it ([Q-080](../QUESTIONS.md)), so a bit that flipped on the disk is a step that runs rather than a layer served. The hash is over each mebibyte and then over those, so that a layer of a few hundred megabytes is checked on every core |
| A layer that cannot be read whole | Read before anything is put back, so the image is as it was and the step runs |

Doing the work is always correct. Serving the wrong bytes never is.

One thing is neither a hit nor a miss: a layer read back whole that the image
then cannot take part of the way through. The image is changed by then, and
running the step over a half-changed tree builds on a state nobody described, so
**the build stops** and names the step. Not a case a build meets: the entry's
address covers every step before it, the base image and the archive, so the tree
it is applied to is the one it was made on — and its hash was checked before
anything was put back.

The one thing that is **not** a miss is an entry that cannot be *written*. That
is reported — in the build's output, not as a failure — because a build that
silently caches nothing looks exactly like a build that caches everything and
is slow for a reason nobody can see.

## Where it is

`$XDG_CACHE_HOME/atomos`, or `~/.cache/atomos` — each only when it is an
absolute path; with neither, the build refuses and asks for `--cache`, rather
than guessing a directory the machine may clear — and five directories in it:
`steps` for what steps produced (and the folded base image), `blobs` for what
the registry served, `recipes` for what the build facility built, `packages`
for Debian's packages, and `sandbox` for every running build's working
area. A cache belongs where the operating system
expects one, because that is what makes "the system may clear it" true rather
than a claim.

Until 2026-10-04 the four were one level deeper, in `atomos/steps/`; a cache
from before then is not read and can be deleted.

`atomos build --cache <dir>` puts it somewhere else; `--fresh` does every step
again. Neither changes what the build produces: a build from a full cache and a
build from an empty one produce the same image, and that is the property the
tests are about.

And a build done again is its cache's (round 16): the `effect` stage's
`the_same_configuration_built_twice_is_the_same_image` builds the office
gateway once more where it was just built, and holds that every step came from
the cache -- as the summary and the record say -- within a minute (it takes
1.4 s), into the image byte for byte. A cache that misses is a regression a
merge does not pass, not a slowness somebody notices weeks later.

## Two stores, not one

`steps/` holds what steps produced. `blobs/` holds what the registry served,
under the digest it was served under. They are separate directories because a
step's key and a blob's digest are both sixty-four hexadecimal characters and
mean entirely different things; one answering for the other would put a
compressed tar where an image's changes should be.

A blob cannot go stale — it is addressed by the digest of its contents — so a
build asks the cache before the registry. What it does **not** cache is the
answer to "which digest is this tag today": a tag can move, and that is the
question a build has to ask afresh. So a second build still talks to the
registry, and still does not download the image.

What comes back out is checked against the digest that asked for it. Hashing a
few hundred megabytes costs a fraction of fetching them again, and an
unverified layer is arbitrary code in the image.

## It does not grow without bound

The cache keeps **fifty gibibytes**, all of it together, and throws away what
has gone longest unused (Q-213): the steps' results, the blobs, and Debian's
packages in the pool, `packages/pool` ([the packages](packages.md)) --
whichever of them it is in, the oldest goes first. Of the packages only the
`.deb` files are counted and taken: a package still being written, whose name
starts with a dot, is not the cache's to touch, and a package taken is fetched
again, checked against its index, the next time a step wants it. A package a
build finds there and hands over is used, as an entry read is.

A package step's layer is tens of megabytes and every other step's is a couple
of kilobytes ([measurement 0006](../measurements/0006-the-package-step.md)), a
base image a few hundred megabytes: fifty gibibytes is months of a build
machine's work. Walking that many entries takes a quarter of a second,
once per build ([measurement 0072](../measurements/0072-a-cache-of-fifty-gibibytes.md)).

**It may be set**, by `--cache-size` or `ATOMOS_CACHE_SIZE` -- a size as a
configuration writes one, `80GiB` -- the flag before the variable. This page
used to argue the other way: a cache with a setting is one somebody sets too
high once and never looks at again. The owner decided it may be (Q-213),
because the disk it is on is the build machine's operator's to know and the
tool's is not; it stays a setting of the tool, never a field of a
configuration, which describes a machine rather than where it is built.
`--fresh` keeps what it makes under the same ceiling.

**What is thrown away is only ever an entry**: a file named in hexadecimal in
a folder of two hexadecimal characters, beginning with the store's own header.
Trimming follows no link and counts nothing else, so a store opened on a
folder that holds anything but a store -- a mistyped `--cache` -- takes
nothing of it. Nor does a store read, write or take away anything through a
link inside it -- its staging folder, a folder of entries, an entry: a
store's folder may have come with somebody's repository, and a link there
is a miss, a write refused, or left where it is; of Debian's packages, only the `.deb` files in
`packages/pool` themselves.

"Used" means **read as well as written**, so the entry every build wants stays
and the one nothing has asked for since goes. Tidying happens after a write and
takes what has gone longest unused first, so the entry just written is the last
to go: a write never pushes itself out — unless the entry alone is larger than
the whole ceiling, which is written and gone again.

Not after every write: tidying looks at every entry, and on a store holding a
few images that was most of what a write cost. The first write a build makes
walks the store and notes what it holds; every write after it is counted
towards that, and the next walk is when the count says the ceiling may be
passed ([measurement 0018](../measurements/0018-a-walk-per-write.md)). Another
build writing to the same store at once is not counted, and is found at the
next walk.

A write that never finished — a crash, a killed build — leaves its file in the
staging directory, where nothing reads it. Tidying takes away what is a day
old there, so the leftovers of a crash count for no more than a day.

## Related

- [The plan](plan.md) — where a key comes from
- [What a module is](modules.md) — what a step reads, and how it says so
