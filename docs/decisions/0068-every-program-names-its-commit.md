# 0068 -- Every program names its exact version and commit

**Date:** 2026-12-13 · **Status:** accepted 2026-12-13, an implementation
detail the developer session decided for the release step's identity check
(roadmap M2.11); amended the same day after its review -- a stated commit
held to the repository, untracked files, `--from-record`'s rule -- and
renumbered from 0065, which the TPM vault's decision holds · **Amends:** [§5](../../CONTRIBUTING.md#5-workspace-and-dependency-direction)
(two crates, twenty-nine), the record of a build
([the manifest](../build/manifest.md)) and `--from-record`
([Q-328](../QUESTIONS.md)) · **Paragraphs:** §3, §5, §13

## Context

The release step publishes the bytes stage 3 built and tested, a day or two
before the release is cut. It has to know those bytes are the release's:
built from exactly its commit, from a tree with nothing else in it.
`atomos --version` said `atomos 0.1.0` and nothing more; no program beside it
said anything, and the record of a build named the atomos that made it by
its version alone -- which every commit between two releases shares.

## Decision

**Every program says one line**, through one helper,
`atomos_version::Identity`:

```text
atomos 0.1.0 (7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf 2026-12-13)
```

-- its name, the workspace's version, and in brackets the commit it was
built from, forty hexadecimal digits, `-dirty` after them where the tree
could not be shown to be that commit, and the day the commit was made, at
UTC; or `(unknown)` where the build could neither read nor be told the
commit. `atomos --version` and `-V` say it through clap; `atomos-testd`,
`atomos-keyring`, `atomos-dyndns`, `atomos-pools` and `atomos-installer`
say it to `--version`, their one argument; `atomos-init`, which takes no
argument -- PID 1's are the kernel's, and it never exits -- says it as the
first line it writes to the journal, so that a boot's log names the atomos
that made its initramfs.

**The commit is the build's, never the moment's.** The build script of
`atomos-version` reads it from the repository that holds the crate.
`ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE`, set together, state it -- the
release step -- and stating it vouches for nothing: where a repository
holds the crate it is read all the same, a commit stated that is not its
`HEAD`, or a day that is not that commit's, stops the build with a message
naming both, and a tree that is not the commit says `-dirty` whatever was
stated; a repository that cannot be read leaves the commit stated, marked
`-dirty`. Only where no repository holds the crate -- none above it, or one
that does not track its manifest, a tree unpacked from an archive -- is the
commit the two state by the statement alone. One without the other, or
either written otherwise, stops the build. Nothing of the time or the
machine a build runs on goes in: one commit says the same on any machine on
any day (§13, roadmap M2.8 and M2.10).

**Read without running Git** (§3). A build script is a build path, and the
`contract` stage refuses `Command` in one; no exception (§15) covers Git.
So `atomos-revision` reads the repository's own files as Git writes them
(`gitrepository-layout(5)`, `gitformat-index(5)`, `gitformat-pack(5)`):
`.git` or a linked worktree's `.git` file and its `commondir`; `HEAD`
through symbolic references, loose or in `packed-refs`; the commit, loose
or in a pack, made from its bases where it is a delta, by offset or by
name, the alternates searched as Git searches them, quoted paths and alternates of
alternates five deep among them; its tree and its committer's time through
the vault's reader of a commit and its civil day (§5d rule 28). Zlib is
Debian's, SHA-1 OpenSSL's (§3, §4). Every object read is held to its name,
and what one object and everything it is made from may hold, inflated, is
bounded at 16 MiB -- the commit `HEAD` names and the commits its deltas are
made from are some hundreds of bytes each -- as an index's paths are at the
kernel's `PATH_MAX`, so that a broken or hostile `.git` exhausts nothing.

**`-dirty` is feasible without Git, and exact.** The tree is clean when
the tree a commit of the index would hold -- computed as `git write-tree`
computes it -- is the commit's tree, every path the index holds is in the
working tree as the index says -- of its kind and mode, and with the bytes
it names, each file hashed as a blob rather than believed by its time and
size, which a file changed within one tick of the clock keeps (Git's
"racy" case) -- and the working tree holds no file the index does not and
the repository does not ignore. That last is `git status`'s judgement, not
`git describe --dirty`'s: a file nobody added can change the bytes built --
a source file a build script hashes, a `build.rs`, a `.cargo/config` --
and a release's identity has to cover it. What ignores a file is what the
repository says: its `.gitignore` files and its own `info/exclude`, read
with Git's own rules (`gitignore(5)`, `wildmatch` ported rule for rule);
never a user's `core.excludesFile`, which would make the marker depend on
whose home the build ran in. Anything that cannot be shown is dirty, never
clean: a conflict, a path to be added, a sparse checkout, a submodule, a
split or sparse index, an extension a reader has to understand, an index
that cannot be read -- the marker says the tree could not be shown to be
the commit, and a build nobody can vouch for never passes the release's
check. Each reason is said as the build script's warning, naming the first
path that differs. Hashing every tracked file costs some tens of
milliseconds for this repository's 1,500 files and 21 MB.

**The build script runs again when the answer may change**, and never on
every build: for the two variables, `HEAD`, the branch's file -- or
`packed-refs` and the directory a commit would write the branch's file in
--, the index, the repository's exclude file, and the working tree. Cargo
watches a directory with everything beneath it, so a directory with nothing
ignored beneath it is watched whole, and one with an ignored directory
beneath it -- the top of the tree, whose `target/` every build writes, and
`fuzz/` -- by its entries one by one. The gap that leaves, and the one
other: a path new directly in such a directory, or a tracked one restored
there, is seen at the script's next run rather than at once; and a file
edited between the script hashing it and the compiler reading it gives one
build of new code under the old answer. Neither reaches a release, which
builds from an untouched checkout where the script runs first, and the
pipeline's check holds every program to Git. The price: an edit to any
tracked file builds `atomos-version` and the programs that say it again,
once per profile; Cargo rebuilds what depends on a crate whose build script
ran, whether its answer changed or not.

**A release is held to one pattern**, `ci/release-identity.ere`: the line a
clean build of any of the programs says -- its name, a version with or
without a pre-release, the commit and its day -- and neither a dirty one's
nor an unknown one's. The release step reads the file; the `docbuild` stage
builds every program that answers `--version` and holds each to it, and to
Git itself -- the commit `HEAD`, `-dirty` exactly where `git status` sees
anything with no user's excludes file, the day Git's, the version the
workspace's -- on every stage 2. The reader is held to Git on repositories
Git itself writes, too: every index version, the untracked cache and
`index.skipHash`, packs whose `HEAD` is a delta by offset and by name,
`packed-refs`, a detached `HEAD`, a linked worktree, every kind of change
`git status` sees, and fifty paths against two dozen ignore patterns of
every kind -- oracle tests the mechanism
stage runs (§5d rule 33).

**The record names the builder's commit.** A build's record carries
`commit` beside `atomos`, as `--version` says it, `null` where it was not
known; its bill of materials names it as the property `atomos:commit` of
the `atomos` tool. `--from-record` refuses a record of another commit of
the same version, as it refuses one of another version: the atomos that
builds is an input too. It refuses a record whose commit is unknown --
`null`, or a record older than this -- and every record where it does not
know its own (the coordinator's decision of 2026-12-13).
A record of a dirty build is taken by the same dirty atomos, with the
warning `record-of-a-dirty-build` naming it: developers test dirty builds,
and two trees dirty against one commit need not be the same tree. The reason a step ran again stays
"atomos changed" for another version alone: the cache's epochs are computed
from source, and a commit that changes nothing a step depends on misses no
step.

## Alternatives

- **`git` in the build script** (`vergen`, `git describe`): the simplest,
  and ruled out by §3's check -- a third exception for a convenience is no
  reason (§15).
- **`gix` or `git2`**: maintained and proven (§4), but `gix` is a large
  build for the four formats read here, `git2` a second C library, and
  neither is added for one build script's sake.
- **Dirtiness by stat data alone**, as Git's fast path: wrong for a file
  written within the index's own tick, which Git re-hashes and this would
  call dirty, or, worse, call clean after a racy write.
- **Watching only `HEAD` and the index**: a file edited and not staged
  would leave a clean marker on a dirty build.
- **The statement wins over the repository** (this decision's first form):
  a release step could state a commit over a modified tree, or any forty
  hexadecimal digits, and the line would pass the release's pattern.
- **Untracked files ignored, as `git describe --dirty`**: a source file a
  build script hashes, a `build.rs` or a `.cargo/config` added and not
  committed would change the bytes under a clean identity.
- **The `ignore` crate for the patterns**: proven, but its dependencies
  (`globset`, `walkdir`, `crossbeam`) for one build script's sake, its own
  walk, and small differences from Git's `wildmatch`; the port is some two
  hundred lines held to Git by the oracle tests.
- **A date of the build**: changes the bytes on every day, which M2.8's
  reproducibility forbids; the commit's own date is fixed by the commit.

## Consequences

- `atomos-version` (a leaf every program may link, PID 1 among them) and
  `atomos-revision` (only ever a build dependency) are §5's twenty-eighth
  and twenty-ninth crates; the fuzz targets `read_git_index`,
  `read_pack_index`, `read_refs`, `read_object` and `apply_delta` feed its
  readers.
- Every program's bytes change with every commit, the initramfs's init
  among them: two builds of one commit are still the same bytes, two of two
  commits differ by the line they say.
- A developer's checkout with untracked files it has not ignored builds
  `-dirty`; what a clone should ignore for itself alone belongs in its
  `info/exclude`.
- The programs an image carries -- `atomos-init` among them -- are named by
  their own lines, not by the record's `commit`, which is the builder's;
  nothing yet compares the two.
