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
change is the same bytes ([§13](../../CONTRIBUTING.md)). Every name in the
cache is made the same way: the SHA-256 of what kind of name it is and of
each field it is made of, every one framed by its length
(`atomos_cryptography::digest::Framed`), so that no two lists of fields feed
one stream of bytes and no step's key is ever a block's.

## What it is stored under

The step's [key](plan.md#the-cache-key), which covers the key before it, the
module's epoch, the step's inputs, what the step read, the packages it
installs and the paths it takes over. So an entry is only ever served to a
step that would have produced it.

The **epoch is computed, not maintained**: at compile time, from the module's
own source, every module in the standard library it reaches, the crates
underneath -- every file each one's library compiles, wherever in the
repository it is: the library's module tree from its root -- `src/lib.rs`, or
the `path` its manifest's `[lib]` names -- and what it includes, never a
program's `src/main.rs` or a module only that declares, since nothing that
links the library compiles them -- the workspace's manifest as far as it can
change what is compiled (in one spelling, without its `members` and `exclude`,
the `path` and `version` of an entry of `[workspace.dependencies]` by its
path, and its lints), the toolchain the workspace pins, the features cargo
turns on in each of those crates in every build that builds the module --
unified across one build, so another member's manifest can change them -- and
the package version (`atomos-epoch`,
[decision 0159](../decisions/0159-the-dependency-model-s-engine.md)). The
features are read where running cargo is the job: `cargo xtask build
features` writes what cargo resolves to
`crates/atomos-epoch/data/resolved-features.tsv`, the `deps` stage holds the
file to it byte for byte, and a build from a file written from another lock
or manifest takes every manifest into the epochs and warns until it is
written anew. So a change to a base module invalidates
every module that calls it — `apt` gaining one line re-runs sixteen of the
office gateway's eighteen steps: the first one that installs a package, and
every step after it, because each key covers its parent's. The two before it
are served from the cache. And a release never serves a cache from another
release. The
number used to be raised by hand, and the one time it was forgotten the build
served an image with the defect the change had just fixed.

Every epoch is a **SHA-256** of all that (decision 0007), not a 64-bit
hash: an epoch is part of every key a result is kept and shared under, and
two sources that hashed alike would serve one's result for the other's. It
is a key of **parts**, as a recipe's key is: the package version, the code
of its own crate, each crate beneath, the manifest, the toolchain, the
lock's registry crates and the resolved features, each a SHA-256 of its
own. The build's record keeps the parts of every epoch its steps were kept
under, and a build whose step ran because an epoch moved says which epoch
and which of its parts -- "the epoch of its module zfs moved: its crate
`atomos-init` changed", with both digests -- under "Why steps ran", where
it said "the step changed" before: a person is sent to the crate, not to
the configuration.

**What a step reads of the project is one tree's digest.** A step that
copies a project's file or directory is keyed by the content digest of
what it reads (`atomos-tree-digest`): every name, link target and file
content in the paths' order, a file's mode as Git's one bit gives it and a
directory's as a copy makes it, root's at time zero -- the same function
that names the programs' workspace and a recipe's artefact, and that will
name the tree a command runs over.

**What comes next: keys of content, not chains** (decision 0275 point 7;
roadmap M15.78). A declared resource is keyed by its realiser's epoch, the
facts its declaring modules read, its canonical parameters and the answers
to exactly what it reads (`atomos_composition::key`), and a command by the epochs of the code that
runs it and the digest of the tree before it -- so adding a user first in
the list re-keys only what reads that user, and a comment in the unit
realiser moves the unit realiser's epoch alone, since each realiser's epoch
is made of its own module's reach and the build stops a realiser that
reaches another's. These keys wait for the executor (roadmap M15.79); until
then every step keeps the chained key described above.

**And on the code that ran it.** A module's epoch sees the module's source and
the crates it is built on, not the engine that runs a step: the sandbox a package
step runs in, what goes into it and what comes back out, which candidate of a
package the resolver picks by Debian's version order, the environment a step's
programs see, and how a step's result is written down. A change there changes
what every package step produces — the setuid bits a tree once lost on the way
back out of the sandbox were such a change — so that code gets an epoch of its
own, and it is part of **where** every result is kept. Changing it runs every
step once.

That epoch is **worked out the same way, never listed**. Each kind of result
the engine keeps names the module of `atomos-engine` whose code makes it --
the step runner for a step, the facility for a recipe's result, the reader for
an index table, the store for a compressed block,
the delivery for a test image -- and its epoch is everything that module
reaches: every module of the engine its code goes through, transitively --
`crate::` and `super::` paths, and an `impl` written in one module for
another's type or trait, which whoever reaches the type or the trait runs --
the crates those
modules name, and every crate beneath them, from the lock and the manifests,
with every file each one's library compiles. A list of places kept by hand
did this before, and the code outgrew it unseen: the resolver read Debian's version order from
a module no list named. The build script writes what went into each number
beside it, in the generated file -- the count of modules each reaches is
read there, not here. Today all of the engine's kinds of kept results but the
test image reach all but a few of its modules: its modules lean on each other
(the index keeps its table through the store, the store names the index's
types, the record's fetcher reaches the build), so each epoch is nearly the
whole crate's -- correct, and as fine as the code's own shape allows.

**And on nothing below the first step.** Until Q-375 a key covered what the
configuration says and nothing about the base image it was laid on, so the
base image's digest went into **where** a result was kept (Q-078). No image
starts from one any more: the first step lays the root from nothing, and
where a result is kept is its key and the epoch of the code that ran it,
named as a step from nothing. The keys a plan prints are what they were.

**And, from the first step that installs packages, on the state of the
archive** ([Q-079](../QUESTIONS.md), [§13](../../CONTRIBUTING.md)). A step that
installs packages and was kept yesterday would otherwise be served today, and
this morning's security update would never arrive. So the module that installs
packages says what to ask — the `InRelease` of the image's release, its updates
and its security suite, and Debian's archive keyring, which it carries — and
the engine fetches each, **checks its signature against that
keyring** ([decision 0024](../decisions/0024-a-verifier-of-our-own.md)), refuses
one past its `Valid-Until` or dated in the future, and makes a digest of the
hashes it names for every component's package index. The results of the first
package step and of every step after it are kept under that state as well. When the archive
changes, those steps run again; the ones before the first package step do not.
In every image the first package step is the [package module's
own](../modules/apt.md): the root laid from Debian's essential and required
packages at that state (Q-375) -- so a build at the same state takes the root
from the cache with the rest, and a new state lays it again.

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
cache nor go into it, and none of them can run: dpkg reaches no network
([decision 0034](../decisions/0034-apt-reaches-no-network.md)), and there is no
verified index to fetch its packages from.

**What is current is decided once a day**, not during a build
([decision 0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md),
Q-372, Q-390): atomos checks trixie-security and raises the lock list if
something is new. atomos's own extractor fetches what the list names, and
dpkg installs. What a build takes from the shared package cache is its own
copy -- a clone where the filesystem can make one, a copy where it cannot,
**never a hard link**, since a maintainer script of one build could
otherwise change a package file another project's build is installing at
the same time.

**What was read of the indexes is kept too**, under each index's hash: each
package's name, version, architecture, checksum and file
([decision 0025](../decisions/0025-each-package-checksummed-and-an-sbom.md)) —
fetched and unpacked once per change of the archive. The answer that is kept for
a build that cannot ask names its indexes, so such a build still records each
package's checksum and checks every name a step installs (Q-090).
A build reads a kept table as it lies: what every package says it provides
with the table, each package's relationships and source only where the
resolver or a check asks for them -- a row whose relationships do not read
is refused there, naming the table it was kept of -- and the machines of
one command read it once ([measurement 0564](../measurements/0564-the-catalogue-read-once.md)).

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
that is not the chain's: the recipe's own inputs, and the engine's code that
ran it (decision 0056), and nothing else. For OpenZFS ([the zfs
module](../modules/zfs.md)) the recipe's inputs are the module's epoch, the
release and its SHA-256, the kernel's release, and every package of the build
environment by name, version, architecture and checksum; the engine adds the
epoch of the facility -- the environment it lays, the sandbox it runs the
recipe in, what it takes back out -- so that a change there builds the
module again rather than serving what the old code built. So a step whose own
key changed -- an earlier step's result, the archive's state, the key its
module is signed with -- runs again and still takes the module from the
store: what was compiled once for a kernel is compiled once, whoever signs it
and whatever else changed in the image. The build holds no key: the step hands
the module itself, sealed, to the build's signer, which checks and hashes it
and answers its signature -- never a digest or a key (roadmap M15.155) -- and
its own result is kept under the digest of the module certificate the
signer's answer was made under, and so is every result after it -- no step
before it is (D16): a later step
is made on a tree that holds what the first signed -- a copy of it, an index
of the modules, an initramfs -- and the chain of keys is the plan's, which
names no signer, so it is never served to a build that signs with another
key (found by buildspeed-r2 for D-20261229-1656's share, and tested with two
db keys in one cache). Every build has one (Q-405).

**The base line's recipes are keyed by what their build reads, never by a
module's epoch** ([the recipes](recipes.md#its-key)): the release, the
plan, the line, the epoch of the code that carries a plan out, the
environment, the compilers, and of each input it declares its interface
-- where it only links against it -- or all of it. A module's epoch moves
with a comment in any module it reaches: on 2026-12-23 one in the systemd
module gave OpenZFS's kernel module a new key above, and every tree, VM
and user paid a compile of three minutes for it (effectpool). OpenZFS's
module keeps the key above until it is a recipe of the base line
(02-kernelsign, decision 0300). A recipe of the line is run by its own key
(`atomos_engine::line`, roadmap M24.4), whose `protocol` part is the
runner's epoch; the store still adds the engine's epoch of the facility and
the line's run -- and so of the sandbox they reach -- to a kept result,
since the sandbox that lays and reads a plan's places is the engine's code
and no part of that key -- until it leaves the engine with the store of
content keys.

Nothing of one machine is in such a key, so one `recipes/` can serve many
builds: the acceptance tests link theirs to one directory under `target/`,
as they do the downloads, and the effect stage's recipes job builds every
recipe the example projects reach there before the first test starts
(`atomos build --recipes-only`, [its recipes alone](../../manual/src/concepts/what-a-build-delivers.md#its-recipes-alone)).
The tests' caches serve those recipes and never keep one: each holds the
flag `recipes-served-only` in its directory, and a recipe its store does
not hold fails the build that asked at once, naming the recipe and its key
-- no test builds a recipe, and none falls back to building one. The job
alone keeps, in caches without the flag, and holds the store at the
stage's end to what it left.

A build holds a recipe's key from the moment it looks for the result until
it is kept: `.making-<key>.lock` in the store's staging folder, taken as
every file arriving there is. A build that asks for a key another holds
waits for it, and finds the result kept when its turn comes -- so two builds
that need one recipe at once build it once. The lock is the kernel's
(`flock`), let go with its holder however that ends: one killed while it
builds holds nobody up, and the next takes the name it left behind. Its name
is taken away only by its holder, while it holds it, and a waiter that gets a
lock whose name has gone since it opened it opens it anew -- so the
collection, which takes away a name a day old only under the same lock,
never takes one somebody holds or waits for. Two builds that keep the same
key at once each write a file of their own and name it; what is found is the
one or the other, whole, and checked against its seal.

### The acceptance tests' steps

Within one run of the QEMU acceptance tests, the tests that opt in share
the results of steps with the same key (D-20261229-1656, amending
[Q-081](../QUESTIONS.md)). The runner that starts `cargo test` -- the CI
driver's effect stage, a lane's `vm-qemu.sh` -- makes a directory of the
run's own, names it in `ATOMOS_TEST_STEPS_SHARED`, holds it while the run
lasts, and takes it away as the run ends -- one a run left behind, killed
before it could, is held by nobody, and the next run to make one takes it
away: two runs, and two hosts, share nothing, and without the variable
-- a person's plain `cargo test` -- nothing is shared. The harness's
builders link it into a test's cache as `steps-shared`, with the test's
name in `steps-noted-as`; the double builds and the examples' first builds
never do, and hold their caches to naming no run. A build whose cache
links a share is served a step's result from it where its own store does
not hold one, keeps what it runs there rather than in its own store, and
holds each step's key there -- `.making-<key>.lock`, the recipes' lock --
from before it looks for the step's result until it holds the next step's,
hand over hand -- or, where the result is there, only until it finds it,
so that the tests behind the one that kept it are served side by side: a
test that needs a key another test of the run holds waits, and finds the
result kept, so every distinct step runs once a run,
a package step's too, after which a build runs every later step itself
(Q-082) and the tests behind it are served each. The run notes each step that ran (`ran/`) and each served
from the share (`served/`), and the driver says the counts as the stage
ends; a note that cannot be written is among the build's warnings, as a
result that cannot be kept is, and never fails it.

The two records of the step store kept by what they hold are shared in the
same place and the same way (D-20261230-1927-17, after runsharecount
counted that a run of `clocked::` derived 96.7 % of its tables and
compressed 81.3 % of its blocks again under a name another build of the run
had made): a package index's table, under its index's SHA-256, and a
compressed block, under the hash of what it holds and the compressor's
description -- each under the name it has in a test's own store. A build
whose cache links a share is served one from there where its own store does
not hold it, and keeps what it makes there; where neither holds it, it
holds its name -- `.making-<name>.lock` -- looks for it once more, and
makes and keeps it, so that a test that needs it meanwhile waits and is
served it: the run's packs overlap, and up to a seventh of the blocks a
pack made again had a first not yet kept when it began. A table's rows
carry the SHA-256 every package is held to, so a served table is a link of
the packages' verification: it is sealed by its SHA-256 as every entry is,
and held to its seal when it is served. The double builds and the examples'
first builds make their own, as they run their own steps.

Once a night the run shares nothing and compares (`cargo xtask schedule run
steps-compared`): the directory named in `ATOMOS_TEST_STEPS_COMPARED`,
linked as `steps-compared`, serves nothing; a test keeps each step's
result, table and block as its own, and holds it, byte for byte, to the
first the run kept under the same key. A layer holds no time of a file's,
only what the image holds -- each path's content, mode, owner and
attributes, and who wrote it -- so the comparison is of the raw layers'
digests: the guard's whole run compared 5,225 later runs of steps, and the
final tree's six unshared part runs 14,661 more, every one keeping the
result its first kept ([measurement
0541](../measurements/0541-the-acceptance-tests-image-steps-shared-within-a-run.md),
which counts what sharing saves too). One that differs is written down in
`differences/`, naming the step's summary and module, both tests, both
digests and the paths whose entries differ, and fails the guard; one alike
is noted in `alike/`, so that a later run of a step that is in neither -- a
note that could not be written -- fails it too, as a run in which no step
ran twice does. A table or block that differs is written down in
`differences/` too, its name beginning with `table.` or `block.` -- naming
the index or the block, both tests, both digests and the first byte that
differs, a pack's first forty --, and each build notes its tally in
`records-compared/`, a row of how many it held to a first, how many were
alike, how many differed and how many it could not hold to one -- a pack's
note says it began until its tally takes its place: a table or block that
differs or could not be compared, a tally that does not read, a pack that
began and never tallied, a note of no kind, and a run in which no table or
no block was made twice each fail the guard. What a shared run no longer
sees is a second run of an identical step and a second making of a table or
block: a result that is not repeatable, or made otherwise for one test,
which the guard finds, and a step that fails only by chance on a later try,
which is the flakes stage's. So the guard keeps each of its runs in the
machine's history (`steps-compared.tsv`), and `cargo xtask validate schedule
steps-compared` is red where its last run ended more than 48 hours ago,
did not find every repeated step, table and block alike, or is not there: a
share that went unguarded is never silent.

## And the image it was packed into

Packing the tree is most of a warm build — compressing 240 MB at zstd level 15
again, block by block ([measurement 0013](../measurements/0013-packing-the-image.md)).
So the compressed blocks are kept too, each under the hash of what it holds, the
compressor's description (libzstd's version and the level) and the epoch of
the code that keeps it and of the compressor that calls libzstd, worked out as
the steps' is, sealed like every other entry. A block whose bytes are the same is found rather than
compressed; a changed file is a changed block and nothing else moves; and the
image is byte for byte what a cold build writes, because a block another libzstd
made has another name. A build told to be fresh compresses everything and keeps
it ([Q-028](../QUESTIONS.md)). A tree packed before, by the same code, dated
and salted alike, is not packed at all: the pack is an action of the output
index, and its image and verity partition are read back whole
([below](#the-bases-one-store)). The record counts the blocks a build
compressed and those it was served, each with the bytes they hold
([the manifest](manifest.md), `actions`).

## A cache never fails a build

Every way of not having something is the same answer — **a miss**:

| | |
| --- | --- |
| A key that was never stored | The normal case |
| An entry a crash left behind | Entries are written to a file of their own in their key's folder and renamed within it once whole, so nobody reads one being written -- a rename within a folder locks that folder alone, where a rename from the staging folder into it, as entries were moved until 2026-12-27, took the file system's one lock of such renames, which six builds at once queued on by the hundreds; and a file with no name (`O_TMPFILE`) linked into place cost more on XFS still, whose allocation group keeps every unnamed file on a list under one lock ([measurement 0459](../measurements/0459-a-stage-under-six-builds-at-once.md)). A feed, whose key is known only once it is whole, is written with no name in the staging folder and linked under its key. They are not synced to the disk first, so a crash can leave one whose bytes did not all arrive: one cut short fails the length below, and any other fails the hash ([measurement 0018](../measurements/0018-a-walk-per-write.md)) |
| An entry from a version that wrote layers differently | The magic at the front says which version wrote it |
| An entry whose length does not match what is there | A promise about what follows that the file does not keep |
| An entry that does not match the hash noted for it | Every entry carries the hash atomos noted when it kept it ([Q-080](../QUESTIONS.md)), so a bit that flipped on the disk is a step that runs rather than a layer served. The hash is over each mebibyte and then over those, so that a layer of a few hundred megabytes is checked on every core |
| A layer that cannot be read whole | Read before anything is put back, so the image is as it was and the step runs |

Doing the work is always correct. Serving the wrong bytes never is.

One thing is neither a hit nor a miss: a layer read back whole that the image
then cannot take part of the way through. The image is changed by then, and
running the step over a half-changed tree builds on a state nobody described, so
**the build stops** and names the step. Not a case a build meets: the entry's
address covers every step before it and the archive, so the tree
it is applied to is the one it was made on — and its hash was checked before
anything was put back.

The one thing that is **not** a miss is an entry that cannot be *written*. That
is reported — in the build's output, not as a failure — because a build that
silently caches nothing looks exactly like a build that caches everything and
is slow for a reason nobody can see.

## Where it is

`$XDG_CACHE_HOME/atomos`, or `~/.cache/atomos` — each only when it is an
absolute path; with neither, the build refuses and asks for `--cache`, rather
than guessing a directory the machine may clear. In it, the places that hold
entries: `steps` for what steps produced, `blobs` for every download of a known
digest ([below](#a-download-is-held-on-every-read)) and every file of an
artefact the base's store keeps, `manifests` and `outputs` for that store's
manifests and output index ([below](#the-bases-one-store)),
`recipes` for what the build facility built, `scan` for the feeds a scan
fetched, `packages/pool` for Debian's packages, and `tests` for the images
made from an image for a test -- and `sources`, the recipes' pinned
sources, which a collection keeps whole and only `atomos cache clean`
empties ([the recipes](recipes.md#the-source-store)).
Beside them, what keeps them in bounds:
`roots` for what each record still uses and `leases` for the builds running
now; and what is no place's, each bounded as [below](#it-does-not-grow-without-bound):
`sandbox` for every running build's working area, `prober` for the test's
other machine and its own cache, `lock` for the images `atomos lock update`
builds, `test` for the files of a test run that failed. A cache belongs
where the operating system
expects one, because that is what makes "the system may clear it" true rather
than a claim.

`atomos build --cache <dir>` puts it somewhere else; `--fresh` does every step
again, and nothing more: what the build made -- a step's or a recipe's result,
a table read from an index, a compressed block, a remembered answer -- is not
taken from the cache, and its downloads are, each held to its checksum
([below](#a-download-is-held-on-every-read)). Neither changes what the build
produces: a build from a full cache and a build from an empty one produce the
same image, and that is the property the tests are about.

And a build done again is its cache's (round 16): the `effect` stage's
`the_same_configuration_built_twice_is_the_same_image` builds the office
gateway once more where it was just built, and holds that every step came from
the cache -- as the summary and the record say -- within a minute (it takes
1.4 s), into the image byte for byte. A cache that misses is a regression a
merge does not pass, not a slowness somebody notices weeks later.

## Two stores, not one

`steps/` holds what steps produced, and beside the steps' results what is
kept under an outside's name rather than its content: the last checked
answer about the archive (Q-277, Q-328), the mirror a race chose, a
registry's token source, a package index's table, and the compressed
blocks. A run of tests that shares its steps (D-20261229-1656) shares the
steps' results, and with them the package indexes' tables and the
compressed blocks (D-20261230-1927-17), from a place of its own
([below](#the-acceptance-tests-steps)): each is kept under a key of what it
holds -- a step's key, an index's SHA-256, a block's content -- which names
the same thing for every test of the run; a test's answers stay its own,
since no such key names them. `blobs/` holds what was downloaded -- what
the registry served, a package index, a pinned file -- under the digest
that names it, and every file of an artefact the base's store keeps, which
a digest names in the same way ([the base's one
store](#the-bases-one-store)). They are separate directories because a
step's key and a blob's digest are both sixty-four hexadecimal characters
and mean entirely different things; one answering for the other would put a
compressed tar where an image's changes should be.

A blob cannot go stale — it is addressed by the digest of its contents — so a
build asks the cache before the registry. What it does **not** cache is the
answer to "which digest is this tag today": a tag can move, and that is the
question a build has to ask afresh. So a second build still talks to the
registry, and still does not download the image.

What comes back out is checked against the digest that asked for it. Hashing a
few hundred megabytes costs a fraction of fetching them again, and an
unverified layer is arbitrary code in the image.

## A download is held on every read

**Every download comes from the one content-addressed cache, held to its
checksum on every read** (the owner, Q-307). A file of a known digest comes
into a build one way, `Cache::download`: from `blobs/` under the hash that
names it -- a SHA-256, the SHA-512 npm pins a package by, or the `h1:` Go
pins a module's files by (followed by `01` for a zip, `02` for a `go.mod`) --,
where it is there and holds, or fetched, held to that hash and the size
named with it, and kept. What names it is a signed list or a pin:

| Download | Named by |
| --- | --- |
| A package index, `Packages.xz` | The release file, verified against Debian's key |
| The rescue shell's package | The index, by the same chain |
| A pinned download | The project's lock list |
| A recipe's source | Its module's pin, which the publisher's signed list of checksums names |
| A toolchain's part, a crate | The toolchain's signed manifest; the crate's lock file |
| A registry's blob | The manifest that names it, by its digest |
| A file of a finished release a recipe keeps (`Facility::keep_file`), the firmware's | The recipe's result, its manifest, by its SHA-256 and size; the release by its pin ([kernel](../modules/kernel.md)) |
| A package a project's command builds with, and a crate or module a program atomos itself ships is built with | The lock its ecosystem's tool wrote -- `package-lock.json` by the SHA-512 or SHA-256 of each entry, `Cargo.lock` by each crate's SHA-256, `go.sum` by each module's `h1:` ([decision 0326](../decisions/0326-a-project-s-build-time-commands.md) point 21; [the specification](../specification/ecosystem.md)) |

Debian's packages are kept in `packages/pool`, as `<sha256>.deb` -- each its
own file, which a step is handed as a copy -- and are held to the SHA-256 the
verified index names on every hand-over in the same way
([the packages](packages.md#4-kept-by-what-they-are-for-every-project)).

**A broken download is thrown away and fetched again.** A kept file that does
not hold -- a byte changed on the disk, a file cut short -- is never served,
nor marked used: it is taken away with one `unlink(2)`, of the file read and
not one a writer has renamed into its place since, and fetched again into an
empty place. One fetched that does not hold is refused, naming the address,
and not kept.

**Fresh or not.** A download is checked against the list that names it, not
trusted as what atomos made; so `--fresh`, which distrusts what atomos made
and runs every step again, takes its downloads from the cache all the same,
and a fresh build fetches nothing a kept file holds. What a build reads of a
download -- an index's table, the rescue shell taken out of its package -- is
atomos's own output, kept under a seal of atomos's own: a fresh build reads it
again from the download. Such a reading kept and served notes the download it
was read from as used, so that the build's root reaches it.

What is not a download of a known digest is asked every build: a release
file, which says what the archive's state is now (Q-079); what a registry's
tag names; a download that no lock list pins yet, which is fetched, pinned by
its SHA-256 and kept, the next build taking it as every other download
([a pinned download](packages.md#2-which-packages-resolved-once-into-a-lock-list)).
The scan's feeds are a place of their own, `scan/`, each kept by the SHA-256
of its document and held to it on every read ([the scan](scan.md)).

The download path is tested on its own, from an empty cache of its own: the
offline whole build fetches every package, index and the rescue shell's
package from the test archive into an empty cache, builds again from what it
kept, builds fresh fetching nothing, and builds again after a kept package,
each kept index and the rescue shell's kept package were each damaged on the
disk -- each detected, thrown away and fetched again, the image byte for byte
the same.

## The base's one store

**Everything fetched and everything built for the base is to be kept in
one central, optimised store** (the owner, 2026-12-24 01:38,
D-20261224-0138-5; roadmap M15.123; basebuildplan §3.4). Built so far, it
is three places of the cache, `atomos_cache::content` -- with two fetched
kinds still in places of their own, and of a build's actions only the
image's own writing it yet (both below):

- **`blobs`, every file by the SHA-256 of its bytes** -- the downloads, as
  above, and every file of every artefact. A download and a built file
  under one digest are the same bytes, so they are one entry: a header a
  recipe installs unchanged from one version to the next, or a source
  fetched twice, is kept once. A file is kept compressed by Zstandard at
  level 9 where that makes it smaller, and as it is where it does not -- a
  package, an archive -- and every reader is handed the bytes that were put
  ([measurement 0356](../measurements/0356-the-base-store-s-compression-level.md):
  3.12 times smaller at 90 MB/s, read at about 1.5 GB/s at any level).
  The entry says it is compressed, never the bytes: a `.zst` download
  stays a `.zst`. Every reader is handed the bytes, a download's reader
  that knows no length too: a file a recipe installs as it was fetched is
  one entry, never a miss that fetches it again. A compressed entry is
  decompressed no further than one byte past the length its header says --
  and its reader's, where it knows one -- and held to its digest; an entry
  of another length than asked is whole and stays -- what asked is wrong
  -- and only one cut short or damaged is taken away. A file is kept and
  laid as it comes, compressed and decompressed as it is read and never
  held whole, so that a debug part of gigabytes costs a buffer, not its
  size, of a build's memory.
- **`manifests`, each artefact's manifest**: a tree for each of its parts
  -- `runtime`, what the image ships; `development`, what other recipes
  build against; `debug`, the debug information split from its ELF files
  -- written in one canonical form and named by the framed SHA-256 of it.
- **`outputs`, the output index**: for every action's key, the digest of
  what it made -- so far each of the image's own actions (below).

**What is one store, and what is not yet.** `blobs` is shared: every
download the engine fetches by digest and every file of every artefact.
Two fetched kinds keep places of their own for now, each for a reason
that is a decision's, not this store's:

- **`sources/`, a recipe's pinned source**, is a *retained* place
  ([decision 0091](../decisions/0091-the-cache-kept-by-reachability.md),
  amended 2026-12-23): kept for good, outside every cap, because it is
  what a release's corresponding source is published from and what a build
  rebuilds from once the project has taken its release down. `blobs` is
  collected by reachability alone; a source there would go with the last
  root that reached it.
- **`packages/pool`, the build environment's Debian packages**, is a place
  of `<sha256>.deb` files: each is handed to apt as a clone of the whole
  file under the name apt asks for, which an entry behind a store's header
  cannot be.

So a source tarball that is also a file of a tree is kept twice today.
Folding both into `blobs` -- retention by root instead of a retained place,
and entries a package can be cloned from -- is roadmap M15.124, which has
to decide 0091's retained sources and Q-307's one download cache anew.

**A tree is kept in its normal form**, so that two stores of one tree -- two
machines, two accounts, two times -- are one manifest. It is the workspace's
one description of a tree of files (`atomos-tree-digest`, ruling 10 of
2026-12-27), and what the form leaves out is said in that description's own
fields: its top a directory of mode 0755, root's, at the tree's one moment.
A recipe's reading of an artefact and the store's reading of the same
directory name one tree alike. Every entry's time is the recipe's
`SOURCE_DATE_EPOCH`, except a source's, whose entries keep their archive's
times exactly (automake's rules read them); the mode is kept, setuid and
setgid included; there is no owner -- every entry is root's, and a recipe
that installs a file of another account declares it; no extended attribute
is read, and `security.capability` is carried only where the recipe declares
it, on a file; a file under several names is kept once and linked. Holes are
the content's, not the filesystem's: a file is kept as its length and its
bytes, and laid again with a hole for every block of 4096 bytes that holds
nothing but zeros -- so that one tree is one manifest on any filesystem. A
device, a FIFO or a socket is refused. Every entry is looked at and opened
by its name in its directory, held open, never through a link, and a file is
refused where it is not, when read, a regular file of the length it was
opened as. A tree laid again -- a source, the headers a recipe builds
against -- is laid where nothing is, never through a link, as the account
that lays it, without setuid, setgid or capabilities: a power in a build's
input would be a power in its sandbox. A laying that fails leaves nothing
behind.

**Each key is written once** (roadmap M15.45). The index records an
action's output digest and how long it took, and the entry is put in
place by a link that makes no name already taken; a broken entry under the
key is replaced, a file that is no entry of the store is said and left.
The same action made again under the same key and yielding other bytes is
**irreproducible: a finding** that names both digests, and the index keeps
the first. Written once holds while the entry is reached: an entry nothing
reaches is collected like any other, and a later build writes its key
anew.

**Early cutoff.** What follows an action is keyed by the digests of its
inputs' outputs, never by their keys: an input made again into the same
bytes leaves every key after it as it was, and nothing after it runs.
**Shallow lookups**: the index answers what a build would do without
restoring anything -- each action's key from the recorded outputs of the
actions before it, in the plan's order; where the image, the UKI and the
tests are all recorded, nothing moves.

**Namespaces, and whom a reader trusts.** Bytes are content-addressed and
held to their digests on every read; the mapping from a key to an output
is a builder's word, and is kept apart by whose it is:

| Namespace | Written by | Read by |
| --- | --- | --- |
| `release` | the release job, on the release machine: the origin's write access protects it | everybody, each entry held to the landing's base line index, which the owner's release key signs for a release (roadmap M24.7); an entry it does not name is refused and the action runs |
| `ci/<pull request>` | that pull request's builds on the gate VMs | its own later stages; never promoted |
| `local` | a person's own builds | that person's builds; never uploaded |

A build reads the release's first and then its own; never another pull
request's or another person's. There is no key of the machine's own: the
store is content-addressed and the base line index is what is signed. A
pull request's namespace is kept apart by its name alone: whoever can
write the store can write any `ci/<n>`, so the gate VMs' isolation from
each other (03-baseci) is what keeps one pull request's word from
another's.

**Emptying.** The three places are bounded as every place is, by what the
roots reach ([decision 0091](../decisions/0091-the-cache-kept-by-reachability.md)).
A build that finds an artefact recorded and restores none of it still
reaches its manifest and every file it names, marked used and noted,
so that its root keeps the bytes the next build restores. The release
machine's daily emptying, built with the release path, roots each
supported release line's base line index, develop's landings of the last
fourteen days and each open pull request's namespace, and takes the rest
above the origin's cap, the longest unused first: the same collection,
with those records as its roots.

**The image's actions are its first** (roadmap M15.79;
[REQ-BUILD-810](../specification/build.md)). After its steps a build does
three dear things to the tree it holds, and each is an action of the
index's: it makes **the image's caches** over it ([the caches an image
carries](image-caches.md)), **packs** it -- the squashfs, its verity
partition and their FEC -- and lays out **the unified kernel image's
assembly**. Each is keyed as decision 0275 point 7 keys an action
(`atomos_composition::key`): the epoch of the code that makes it, the
reach of its own module (REQ-BUILD-728) -- the caches' with the build
sandbox's, which confines their builders -- and the content digests of
what it is handed, of the tree as the build holds it and never of the
steps' keys: the caches by the whole finished tree and the date; the pack
by the tree the caches left, the moment it is dated with, the compressor
with its level and the verity salt; the assembly by the stub, the kernel,
the initramfs and every section, the system's root hash on its command
line among them. A build asks the index before it makes any of them, in
its namespace (below): where an entry is found, its bytes are read from
`blobs`, each held to its digest, and laid -- the paths the caches changed
as a layer, the image and its partition, the assembly -- and nothing is
made: no cache builder runs and no block is compressed; an entry whose
bytes are gone or do not hold is no hit, and the action is made again.
Where none is, the action is made, its bytes kept in `blobs`, reached by
the build's root, and its output recorded once -- another output under
a key it holds is the irreproducibility finding, said, and named in the
record and on the summary's line. Two machines of a run
with one key make it once: the first holds the key while it makes it,
and the other waits and then finds it. A build told to be fresh, and each
of the two builds a reproducibility test compares, finds nothing and
makes every action.

What it costs: a build that made them keeps, beside the image it writes
out, its pack again -- for the office example's machine 285.5 MB of system
image and 4.5 MB of verity partition -- its UKI's assembly, 39.3 MB, and
the caches' layer; the pack's compressed blocks are kept as well, as
above. What it gains, by the medians of three warm builds of that machine
on an idle build VM against two builds of the same tree that made them
(2027-01-02): the caches' stage 0.73 to 0.05 s, the pack's 3.01 to 0.29 s
and 66.1 to 0.29 s of the processor -- a warm build before was served its
blocks, a median 1.65 s on an idle host -- and the UKI's 0.98 to 0.78 s,
of which the assembly is the smaller part ([the phases after the
steps](image-caches.md#the-phases-after-the-steps)).

Not an output: the verdict, which every build judges again; the UKI's PCR
policy and the signatures of the loader and the UKI, made by every build
over the assembly, made or found -- a build holds no key
(D-20261230-0055-4) and no signature is kept; the record. The record says
of each action whether it was made or found, under its key, with what the
pack's compressor and the index tables made and were served ([the
manifest](manifest.md), `actions`), and the build's summary counts them,
on its line `Image`.

**What it does not do yet** (roadmap M15.123): no step's or recipe's
result is in this store yet -- the facility keeps a recipe's result as a
layer in `recipes/` until the executor keeps it here, and 04-actiongraph
wires the cutoff and the lookups onto its other action kinds (M15.78); a
build writes `local` alone -- none knows the pull request it is built for
until the gate VMs' builds say it (01-baseci2), and none can name
`release`; the index records how long each action took, and the executor
is what decides to keep a result's bytes only where making it again costs
more than restoring it (`t_compute > t_restore + epsilon`, primitivesplan
§4.4); sources and Debian's packages keep their own places (M15.124,
above); sources are not yet laid once as a build's read-only lower layer;
the origin, its pull-through copies and the release job's emptying wait
for the release path (basebuildplan §7.2, block 9); a warm build still
asks the archive's release files until the signed base line index answers
(M24.7).

## It does not grow without bound

**What something still uses stays, and what nothing uses goes** (the owner,
2026-12-15; [decision 0091](../decisions/0091-the-cache-kept-by-reachability.md)).
A cache that is cut by size and age alone throws away the root filesystem
every image needs because it was laid a week ago, and keeps a package no
image has named since; one cut by what is still used keeps exactly what the
next build of any machine asks for. That is what Nix's garbage collector
does with its roots, and what this one is built after; the concepts are
[the manual's](../../manual/src/concepts/the-build-cache.md).

**A root is a record.** Every build notes what it reads and what it keeps
of the cache -- every step's result, every recipe, every blob, every
package handed to a step, the image a test boots -- and registers all of it
as the root of the record it writes, `<name>.manifest.json`, in `roots/`:
before the record is put in place, so that a build killed between the two
leaves the record before it, and that record's root, as they were. A step
served from the cache brings what it used when it ran, kept beside its
result, so a build all of whose steps are kept still reaches the packages
and the recipe they were made of; a recipe served brings in the same way
what it kept while it was built -- the firmware's manifest every file of
the releases it names by hash, of which each machine takes a few -- so
that what one machine leaves is still there for the next. A record kept is
a build that can be made again from it
([built from a record](../../manual/src/concepts/building-from-a-record.md)): what
it reached is still there, and what was let go of it is fetched again from
snapshot.debian.org.

**A record is known by its bytes.** A root lives as long as a file of the
record's bytes, by their SHA-256, is at the record's path: a record touched,
copied back from a backup or checked out again keeps its root; one written
anew by the next build of that name, or deleted, ends it, and a collection
takes the dead root away. The bytes are read once, and again only where the
system says the file changed -- its device, inode, length or modification
time. A record moved or archived elsewhere is registered there with
[`atomos cache keep`](../../manual/src/guides/building/manage-the-build-cache.md), which finds the root of the
same bytes where the record was: keep it there before the next build
collects the cache, or copy it first and keep the copy.

**A scan's report is a root of its own.** The feeds of a fetch are the
named root `scan`, which the next fetch replaces. A scan that reproduces a
report (`--feeds <report>`) roots what it took at that report, one root a
report, which no fetch ends: NVD's and OSV's feeds cannot be fetched again
as they were, and a report somebody keeps keeps them. A report a fetch wrote
is kept with `atomos cache keep <report>`, by the feeds it names.

**A running build holds what it uses.** It takes a lease, a file in
`leases/` it keeps locked while it runs, and nothing it used since it began,
nor anything its own record's roots reach, is taken -- so two builds in one
cache, or a build and `atomos cache prune`, never take each other's
entries. Before it takes anything a collection reads the leases again, and
it looks at each entry once more right before it takes it: one used since
the collection began -- by a build whose lease came after -- stays. A lease
whose build died is unlocked by the kernel, and the next collection takes
it away. `atomos test` holds a lease while it finds or makes the image it
boots.

**A cache is one account's, on a disk of the machine's own.** A lease is
`flock(2)`, which NFS emulates with a lock of the process: a collection in
the build's own process would find the build's lease free and take it. So a
build refuses a cache whose filesystem `statfs(2)` names as anything but a
local one -- ext4, XFS, Btrfs, ZFS, tmpfs, F2FS, bcachefs, overlayfs, ramfs,
JFS or ReiserFS -- and says to keep the cache on a local disk with
`--cache` or `XDG_CACHE_HOME`. And it refuses one whose directory belongs to
another account: marking an entry used is setting its time, which only its
owner may, and a cache several accounts share is one none of them can keep
in order. A build service builds as an account of its own, its cache that
account's. An entry that cannot be marked used is an error, never served
unmarked.

**What nothing reaches goes an hour after its last use.** The hour is for
what is in no record yet: a build that failed and is tried again, a program
that keeps entries without a lease. "Used" is read as well as written: an
entry's modification time is set when it is served, which a cache on a disk
mounted `noatime` keeps as well, and which costs nothing to find. Nothing
used within a minute of a collection is taken, whatever its cap.

**Never by a timer**: at the end of every command that builds, of every
scan, and of `atomos cache prune`. A cache nobody builds with is left as
it is, and a build service that builds all day is collected all day. One
collection runs at a time; one that finds another leaves the cache to it.

**Once a command, never between two of its builds.** `atomos build`,
`atomos test` and `atomos lock update` of a project build its machines one
after another, and `atomos install` and `atomos publish` build one. Each
holds the cache for all of its builds, and collects it once, when it ends
-- whether its builds went through or not, since nothing of it runs any
more, and never in place of what stopped them -- and, where a cap is set,
makes room once, as its first build opens the cache. The command's summary
says what the collection freed and kept. A command refused before any build
opened the cache -- a lock list that is not there, a vault that does not
open -- leaves it as it was, and makes none. A collection after the first
machine would take what only a later one reaches where its root is gone:
its record taken away, as in a fresh checkout, or written anew by a build
into another cache. More than an hour after its last use, that is
everything the later machine is about to ask for: the office's file server
then ran 19 of its 21 steps again, warm, where built twice in one cache,
every root alive, it runs none
([measurement 0204](../measurements/0204-a-warm-build-collected-once-a-command.md),
decision 0091 as amended).

**A project's roots are held while it is built.** A command of a project's
machines takes one lease as its first build opens the cache, before any
collection, as a running build does, which names the project: every root of that project, dead or alive, wherever
its checkout was, is then wanted, and nothing it reaches is taken -- not by
the room the command makes under a cap, nor by another command's collection
beside it. A root says the project by its file and by the name the file
gives it; the name outlives the checkout, so that a fresh checkout of the
project elsewhere, as a CI job makes, finds what the last one reached,
however long ago. Once the command ends its lease goes first, and its
collection takes the roots of checkouts that are gone. Two projects of one
name hold each other's roots while either is built, never longer.

**Two caps, each of its own, both optional** ([Q-213](../QUESTIONS.md)):

- **The build machine's**, its operator's `--cache-size` or
  `ATOMOS_CACHE_SIZE` -- a size as a configuration writes one, `80GiB`, the
  flag before the variable -- bounds the whole cache. Past it, once
  everything unreached is taken, what is reached goes, longest unused first
  -- entries last used at the same moment by their place, then by their
  names, so that every file system takes the same -- whoever's it is.
- **A project's**, `cache.size` ([its field](../schema/fields.md)), bounds
  what that project's roots alone reach, and is met by taking only that:
  an entry another project's root, or a root of no project, reaches too is
  never taken for it. A project with a small cap pays for it with its own
  entries, and never with another's.

Without either, reachability alone decides, and the cache is what the kept
records need. With one, room is made as a command's first build begins, and
the cache is collected as the command ends. Neither takes what a running
build holds, nor what a root of a project being built reaches, so a cache
can stay above a cap by what the builds running now need, and a command
that builds several machines can pass it by what they add until it ends --
and the command's summary says so, as it says what each collection freed
and under which cap. Until 2026-12-15
the cache kept fifty gibibytes, all of it together, and took the oldest
first ([measurement 0072](../measurements/0072-a-cache-of-fifty-gibibytes.md)).

**An entry weighs the blocks it takes**, not its length: a step's result of
a few bytes takes a whole block, a sparse or compressed one fewer. A file
linked under two names is weighed once, under the name that stays
longest, and taking one of its names frees nothing until the last is
taken; the name left weighs the file from then on, so that a cap takes it
there too. A collection reads what each file weighs once, when it lists
it, and judges its caps by that reading alone: what it says it kept and
what it says it freed add up to what it found, even where the file system
says another number a moment later. XFS counts a fresh file's delayed
allocation and its blocks both for an instant while it allocates them
([measurement 0334](../measurements/0334-xfs-counts-a-file-s-blocks-twice-while-it-allocates-them.md)).
A file that a name outside the cache's entries holds as well is the
exception: taking its entries frees nothing of it.

**A build service keeps what its records keep.** One that writes every
build to a new output directory keeps every record, and so pins every
closure for ever: it deletes the records it no longer wants, or writes each
build of a machine over the last. `atomos cache show` says what each root
alone reaches -- what would go with it.

**What is taken is only ever an entry**: in a store, a file named in
hexadecimal in a folder of two hexadecimal characters, beginning with one of
the store's own headers -- an entry as it is, or compressed; in
`packages/pool` a `.deb` file and in `tests` a `.sealed` test image, neither
starting with a dot -- one being written does. A collection follows no link:
a place reached through one is another cache's, as the prober's cache links
the downloads of the cache it is in, and is neither walked nor collected; a
store opened on a folder that holds anything but a store -- a mistyped
`--cache` -- takes nothing of it. Nor does a store read, write or take away
anything through a link inside it -- its staging folder, a folder of
entries, an entry: a store's folder may have come with somebody's
repository, and a link there is a miss, a write refused, or left where it
is.

**A collection killed at any moment leaves every entry whole or gone.** An
entry is one file and taking it is one `unlink(2)`, which the system does
whole or not at all; a reader that has it open reads it to its end. There
is nothing to rename aside first. A write that never finished -- a crash, a
killed build -- leaves a file under a name of its own, `writing-` and
sixteen letters, which no key is and so nothing reads: beside its key, in
its key's folder, where an entry is written whole and renamed within the
folder; or in the staging directory, where a feed is written before its
key is known -- there with no name at all where the file system has
unnamed files, which the kernel takes away with its writer. A collection
takes such a name away a day old, as it does a root's file a crash left
half-written.

**What lies beside the places is bounded too**, each by its own rule:

| | |
| --- | --- |
| `sandbox/` | Each running build's working area, locked while it runs: every build clears what a killed one left as it begins |
| `prober/` | The test's prober: a cache of its own, which its builds collect as every build does, the lock list `prober.atomos.lock` it is built from, kept under the digest `prober.inputs` of its configuration and of what the modules ask of the archive, and one set of images each build of it replaces |
| `lock/<project>/<machine>/` | The images `atomos lock update` built, under a digest of the project's path, so that two projects with a machine of one name never build over each other: a machine that left the project goes at the next raise, a project that is gone once the next build command is done |
| `test/` | The files of a test run that failed, kept for a person to read: until the same test next passes, or two weeks at most -- taken away once a build or a test command is done, never by a timer. A run under way holds its own, locked |

## Related

- [The plan](plan.md) — where a key comes from
- [What a module is](modules.md) — what a step reads, and how it says so
