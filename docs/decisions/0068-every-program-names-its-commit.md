# 0068 -- Every program names its exact version and commit

**Date:** 2026-12-13 · **Status:** accepted 2026-12-13, an implementation
detail the developer session decided for the release step's identity check
(roadmap M2.11); amended the same day after its review -- a stated commit
held to the repository, untracked files, `--from-record`'s rule -- and
renumbered from 0065, which the TPM vault's decision holds; amended again
the same day by the owner's decision that gitoxide reads the repository,
not a reader of atomos's own (see Alternatives); amended again the same day
after the review of that change and QA's finding on what the build script
watches -- no object on its word, Git's ownership rule as Git states it, the
watch by file alone -- and by the coordinator's decision that gitoxide's
sha1dc and zlib-rs stay a build script's alone; amended 2026-12-14 after
QA's measurement that `git status` writing the index again built programs
anew: the index is not watched, the files it and the commit name are; and
amended again the same day after the security review found the clone's own
configuration and attributes could have a differing tree read as clean:
every tracked path is held to the index byte for byte here, and the keys
the walk reads that match paths otherwise than byte for byte are pinned ·
**Amends:** [§5](../../CONTRIBUTING.md#5-workspace-and-dependency-direction)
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
`atomos-keyring`, `atomos-dyndns`, `atomos-pools`, `atomos-installer` and
`atomos-update` say it to `--version`, their one argument; `atomos-init`, which takes no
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
`-dirty`. A repository found from the crate's directory holds the crate
unless it disowns its manifest -- neither its index nor its commit has it,
and it ignores it -- and a checkout's `.git` configured bare, or with its
working tree elsewhere, holds it all the same and shows nothing. Only where
no repository holds the crate -- none above it, a bare one's own directory,
or one that disowns it, a tree unpacked from an archive inside a checkout
that ignores it -- is the commit the two state by the statement alone. One without the other, or
either written otherwise, stops the build. Nothing of the time or the
machine a build runs on goes in: one commit says the same on any machine on
any day (§13, roadmap M2.8 and M2.10).

**Read without running Git** (§3), **by gitoxide** (`gix`, the owner's
decision of 2026-12-13). A build script is a build path, and the `contract`
stage refuses `Command` in one; no exception (§15) covers Git. So
`atomos-revision` reads the repository through gitoxide, the Git reader
cargo itself is built on, with only the features it needs -- `status`,
which brings the index, the walk and its ignore rules, and `sha1` --
`default-features = false`: the repository found from the crate's
directory, `.git` or a linked worktree's `.git` file and its `commondir`;
`HEAD` through symbolic references, loose or in `packed-refs`, five deep as
Git follows them; the commit, loose or packed, a delta or not, the
alternates searched; its tree and its committer's time through the vault's
reader of a commit and its civil day (§5d rule 28). What gitoxide's
readers bound and verify, they bound and verify; it fuzzes them itself.

**No object is taken on its word.** An object is named by the hash of its
bytes, and a store need not check it: gitoxide does not hash a loose object
again as it reads it, and an alternate store -- a clone made with
`--reference` -- may be another user's, outside the ownership check. So
nothing that decides the answer rests on an object read as stored: the
commit `HEAD` names is hashed and held to its name; the index is held to
the commit's tree by name, the tree it holds computed as `git write-tree`
computes it, without reading a tree; and every tracked file is hashed. Where
the manifest is in neither the index nor the working tree's commit, the
trees on its way are read and each held to its name. A tree read as stored
only words the reason a tree is not its commit. A collision attack that
sha1dc detects is a hash that names nothing.

**Only a repository this user owns is read.** The search stops where Git's
stops by default -- at the root, and at the edge of the crate's file system
(`GIT_DISCOVERY_ACROSS_FILESYSTEM` unset) -- and what it finds is held to
Git's rule of ownership (CVE-2022-24765) as Git states it: the working tree,
a linked worktree's `.git` file, the repository's directory and its common
one are each the effective user's -- or, for root alone, the user
`SUDO_UID` names. gitoxide's `gix-sec` refuses the plain case, but takes
`SUDO_UID` for any user, so that `SUDO_UID=1000 cargo build` by another user
would read uid 1000's checkout; the rule is checked again here, as Git's.
Another user's repository holds the crate and cannot be read: the commit is
unknown, and a commit stated is held `-dirty` rather than taken on its word.
`safe.directory` exceptions are not read, since they live in a user's own
configuration (below). Of the environment `SUDO_UID` alone reaches the
search -- no `GIT_DIR`, no `GIT_CEILING_DIRECTORIES` -- and the build script
watches it (`atomos_revision::ENVIRONMENT`).

**The repository's own configuration, and nothing it would run.** It is
opened with its own configuration alone: none of the system's, of a user's
home, of the environment, no file it includes. Three things of that
configuration are taken out before anything is read: every `filter` driver,
a program `git status` would run on every file and a build path may not
(§3) -- a file a clean filter would change counts as changed -- and
`core.excludesFile` and `core.attributesFile`, files outside the repository
(below). The configuration without them is committed, and one that cannot
be read again without them opens no repository: the drivers never stay in
force. **Nothing the configuration or an attribute says hides a
difference.** Git's own comparison follows a clone's configuration and
attributes where they would have a tree whose bytes, modes or kinds are not
the commit's read as clean: `core.fileMode = false` passes over the
executable bit, `core.symlinks = false` takes a file holding a link's
target for the link, `core.checkStat` and `core.trustctime` loosen the
record it believes, and `core.autocrlf`, `core.eol`, `core.safecrlf`,
`core.checkRoundtripEncoding` and the attributes `text`, `eol`, `ident`
and `working-tree-encoding` -- the commit's own, or the repository's
`info/attributes` -- convert a file before it is hashed; gitoxide's status
followed every one. So no tracked path is compared through any of them:
atomos-revision holds each to the index itself, reading none of that
configuration and no attribute (below). And the walk for files nothing
tracks, which is gitoxide's, has every key it reads that would match a
path otherwise than byte for byte pinned before anything is read --
`core.ignoreCase`, by which a file beside a tracked one of another case is
taken for it and a pattern ignores paths of any case;
`core.precomposeUnicode`, by which a decomposed name is taken for the
tracked one composed; and `gitoxide.parsePrecious`, by which a pattern's
leading `$`, a literal one to Git, makes the rest ignore files -- each set
to `false` after every value of it is taken out, and read back as the walk
reads it; a key that reads back otherwise opens no repository. `core.protectNTFS`
and `core.protectHFS` refuse paths a checkout would write and compare
nothing, and are not read. A breaker test holds each way: the weak value
set, the checkout made to differ in that one respect, and the tree
`-dirty` -- each one the previous form, gitoxide's status, read clean;
and an oracle test holds that `git status` itself reads clean where
`core.fileMode`, `core.symlinks` and `core.ignoreCase` are weakened, and
this does not. The submodules' own repositories are never opened. gitoxide's status brings
`gix-command`, which runs a filter driver, and `gix-protocol` brings
`gix-transport`, `gix-packetline` and `gix-url` whatever the features --
none of their clients, no network, no TLS, no credential helper or prompt;
`default-features = false` with `sha1` and `status` alone is the least
gitoxide builds with. So the one thing between a repository and a program
it names is that the drivers are taken out, failing closed, and a test
holds that none runs; the `contract` stage's refusal of `Command` reads
atomos's own sources, not its dependencies'.

**What a build script prints is safe to print.** Every path the script
watches and every reason it warns of comes from the repository; a line's end
in either would end Cargo's directive early and start another -- a path
named `x\ncargo:rustc-env=...` would set what the build says -- and an escape
would reach the terminal. `atomos_revision::directive` is the one way they
are said: a path with a control character, or that is not UTF-8, is never
named to Cargo and leaves the tree doubted, saying so -- nor one that begins
or ends with white space, which Cargo trims from a directive's value, and
would watch another path or, one not there, run the script on every build;
a reason has every control character escaped as Rust writes it. A property test and the fuzz
target `write_directives` hold that no line it makes holds one.

**`-dirty` is feasible without Git, and exact.** The tree is clean when
the tree a commit of the index would hold -- computed as `git write-tree`
computes it -- is the commit's tree, every path the index holds is in the
working tree as the index says -- of its kind and mode, and with the bytes
it names, each file hashed as a blob rather than believed by its time and
size, which a file changed within one tick of the clock keeps (Git's
"racy" case) -- and the working tree holds no file the index does not and
the repository does not ignore. The first is compared by name, above. The
second atomos-revision compares itself, entry by entry in the index's
order: the path reached through directories and no link -- a path Git
would reach through a link is not there to it -- a regular file or a
symbolic link as the entry's mode says, a socket, a pipe or a device never
opened; a file's owner's executable bit, Git's, as the mode says; and its
bytes as they are, or a link's target, hashed as a blob and held to the
entry's name. Nothing recorded in the index is believed -- no time, size or
inode, whatever `core.checkStat` or `core.trustctime` say, and no
`assume-unchanged` or file system monitor's mark -- and no conversion
applies, since the bytes on the disk, not their conversion, are what the
compiler reads. gitoxide's walk says the third, with the flags by which it
would take the index's kind of a path for what is there cleared. A sparse
checkout's `skip-worktree` makes the tree dirty. That last is `git status`'s judgement, not
`git describe --dirty`'s: a file nobody added can change the bytes built --
a source file a build script hashes, a `build.rs`, a `.cargo/config` --
and a release's identity has to cover it. What ignores a file is what the
repository says: its `.gitignore` files and its own `info/exclude`, read
with Git's rules by gitoxide's; never a `core.excludesFile` -- the user's
default under `$XDG_CONFIG_HOME` or `~/.config/git/ignore`, which the
isolated opening never reads, nor one the clone's own configuration names,
which is taken out -- since either would make the marker depend on whose
machine the build ran on. Where gitoxide and Git part on a pattern, the tree
is dirty and never clean: the one known, `/x**/y`, whose `**` inside a
component `gitignore(5)` calls two ordinary asterisks and gitoxide reads so,
while Git's `wildmatch` lets it match a `/`; the oracle test holds both
sides of it. Anything that cannot be shown is dirty, never
clean: a conflict, a path to be added, a sparse checkout, a submodule, a
sparse index, an extension a reader has to understand, an index that cannot
be read, a directory the walk cannot list -- the marker says the tree could not be shown to be
the commit, and a build nobody can vouch for never passes the release's
check. Each reason is said as the build script's warning, naming the first
path that differs. Hashing every tracked file is most of what the script
does, on one thread: 0.16 s for this repository's 1,555 files and 22 MB
through gitoxide's status, and 0.04 to 0.09 s for some 1,580 through
atomos-revision's own comparison with the files in the page cache, 0.2 to
0.3 s on a first read (2026-12-14) -- with sha1dc optimised in both
profiles (a build script's dependencies are otherwise not, and it took
1.3 s).

**The build script runs again when the answer may change**, and never for
a file the repository ignores. Cargo runs it again where a path it was told
to watch is newer than the script's last run -- a directory by the newest
time of anything beneath it, ignored files included, so that one new
profiling file under `fuzz/` ran it again and built `atomos_version`,
`atomos_init`, `atomos_pools` and `atomos` anew, and broke the release
step's proof that nothing would be compiled (QA's finding). So no
directory of the working tree is watched. What is: the two variables and
`SUDO_UID`; `HEAD`, the branch's file -- or `packed-refs` and the directory
in `.git` a commit would write the branch's file in, since a path not there
cannot be watched, and which holds nothing a build writes --; a linked
worktree's `.git` file and `commondir`; and every regular file of the
working tree that the commit's tree or the index tracks, or that counts
though nothing tracks it, each by its own path -- a file staged and not
yet committed among them: what fixes the commit and the bytes built. The
index itself is not watched. `git status` writes it again, meaning the
same, wherever it finds an entry racily clean -- a file's time not before
the index's own, as on the first status after a checkout -- and QA
measured it: the build ended at 23:22:46.03, `git status` wrote the index
at 23:22:46.14, and Cargo built `atomos` and `atomos-testd` again. What
the index alone records changes no byte built, and every file it names is
watched by its path. The
repository's configuration and its `info/` -- exclude, attributes,
sparse-checkout -- are not watched: they change how the same bytes are
judged, never the bytes; and the configuration is one file every worktree
of a repository shares, written by much that changes nothing here -- a
branch made, a worktree added -- and watching it ran the script and built
every program again in the middle of the pipeline, when another worktree's
session made a branch. What Cargo's times cannot see, or what is not
watched, is seen when the script next runs, for whatever reason, and not
at once: the configuration or `info/` changed; a file new in the working tree and
not ignored; a mode changed and nothing else, which `chmod` makes without a
time Cargo reads; a file written with an older time (`cp -p`, `rsync -t`,
`touch -r`); a link turned, which Cargo would follow; a tracked file gone
and put back, Git's checkout among the ways, since a path not there cannot
be watched; and what changes the index alone, `git rm --cached` or
`git update-index --chmod`. And a file
edited between the script hashing it and the compiler reading it gives one
build of new code under the old answer. None of these reaches a release,
which builds from an untouched checkout where the script runs first, and
the pipeline's check holds every program to Git and holds that a new
ignored file under `fuzz/` builds nothing, nor `git status` writing the
index again after every entry is made racy. The price: an edit to any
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
workspace's -- on every stage 2; in a clone whose configuration weakens
Git's comparison (above), the two may part, the program `-dirty` and Git
clean, and the check fails rather than passes. The reader is held to Git on repositories
Git itself writes, too: every index version, a split index, the untracked
cache and `index.skipHash`, packs whose `HEAD` is a delta by offset and by
name, `packed-refs`, a detached `HEAD`, a linked worktree, every kind of
change `git status` sees, and fifty paths against two dozen ignore patterns
of every kind; where a clone's own configuration has `git status` see
nothing, to being dirty all the same; and, in namespaces of the tests' own, to the ownership rule
-- a `.git` given to a subordinate id is not read -- and to the file
system's edge -- a crate on a `tmpfs` mounted beneath a repository is held
by none: oracle tests the mechanism stage runs (§5d rule 33).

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
- **A reader of atomos's own** (this decision's first form, some 3,900
  lines: refs, loose and packed objects, deltas, alternates, the index and
  its tree, a port of `wildmatch`, the walk): chosen first, since `gix` was
  then a large build for one build script's sake. Replaced the same day by
  the owner's decision, for three reasons. *A second consumer*: the chroot
  builder reads repositories too, and one Git reader in the workspace is
  less to keep than two. *The security surface*: a review found two defects
  in it -- control characters from `gitdir`/`commondir` reaching the build
  script's `cargo:` lines, and no ownership boundary on discovery (the
  CVE-2022-24765 class) -- the kind of defect a reader of every on-disk
  format of Git keeps finding, and gitoxide's maintainers have already met.
  *Upstream maintenance*: gitoxide is maintained, fuzzed and used by cargo
  itself; a format Git changes is gitoxide's to follow. Its cost, measured:
  94 more crates compiled for the build script (44 before, 138 after), and
  a clean build of `atomos-version` on sixteen cores from some 4 to 6 s to
  some 9 to 15 s, from 15 s of processor time to some 50 -- in a build of
  the workspace, compiled beside the rest; and two implementations the
  build machine did not run before, zlib-rs for zlib and sha1dc for SHA-1,
  beside §4's one library for hashes and decision 0039's Debian zlib. The
  coordinator's decision of 2026-12-13, on the principle the owner accepted
  for the manual's toolchain (Q-407): they are allowed as a build script's
  alone, linked into no program atomos ships. `deny.toml`'s bans deny each
  but where the crate that wraps it reaches it -- `gix` atomos-revision,
  `sha1dc` gix-hash, `zlib-rs` gix-zlib -- the `contract` stage keeps
  atomos-revision under `[build-dependencies]`, and the `deps` stage holds
  that no crate of the workspace but atomos-revision links any of them.
- **`git2`**: a second C library, libgit2, whose ownership check needs
  its own configuration, and nothing gitoxide does not do.
- **Dirtiness by stat data alone**, as Git's fast path: wrong for a file
  written within the index's own tick, which Git re-hashes and this would
  call dirty, or, worse, call clean after a racy write.
- **Watching only `HEAD` and the index**: a file edited and not staged
  would leave a clean marker on a dirty build.
- **Watching the index beside the files** (this decision's form of
  2026-12-13):
  the first `git status` after a checkout wrote the index again, its
  entries racily clean, and built `atomos` and `atomos-testd` anew for an
  index that meant the same (QA's measurement). Watching the files the
  commit and the index name by their paths sees every change to the bytes
  built; what only the index records is seen at the next run.
- **Directories watched whole where nothing beneath them is ignored** (this
  decision's second form): a file ignored and new in one -- a profiling
  run's beside the fuzz targets -- ran the script and rebuilt four crates,
  and a release could no longer show that nothing would be compiled. A new
  file that counts is the one thing watching by file loses at once; the
  release builds from a clean checkout, and the pipeline holds to Git.
- **The script run on every build**, so that nothing is missed: every
  program linked anew on every build, and no release could show that
  nothing would be compiled.
- **The index's recorded times cleared**, as the second form did: a file
  truncated and given the time 0 matched the cleared record under a
  configuration that compares no inode (`core.checkStat = minimal`), and
  went unhashed.
- **gitoxide's status for the tracked paths, every entry made racy** (this
  decision's third form): every file was hashed, but through the clone's
  configuration and attributes -- `core.fileMode`, `core.symlinks`,
  `core.autocrlf`, `ident`, `working-tree-encoding` and the rest -- each of
  which read a differing tree clean (the security review of 2026-12-14).
- **Those keys pinned to their strict values in gitoxide's configuration**,
  as the review proposed: it closes the keys, not the attributes -- the
  commit's own `.gitattributes`, this repository's `* text=auto eol=lf`
  among them, convert a file with carriage returns to the committed bytes
  -- and any key a later gitoxide reads would open the path again.
  Comparing the bytes itself reads nothing that can.
- **The statement wins over the repository** (this decision's first form):
  a release step could state a commit over a modified tree, or any forty
  hexadecimal digits, and the line would pass the release's pattern.
- **Untracked files ignored, as `git describe --dirty`**: a source file a
  build script hashes, a `build.rs` or a `.cargo/config` added and not
  committed would change the bytes under a clean identity.
- **The `ignore` crate for the patterns**: its own walk, and small
  differences from Git's `wildmatch`; gitoxide's walk and patterns are
  Git's, held to Git by the oracle tests.
- **Git's `safe.directory` exceptions honoured**: they live in a user's
  global configuration, which would make whether a tree is read at all
  depend on whose home the build ran in; a build of another user's
  checkout states its commit, or runs as its owner.
- **A date of the build**: changes the bytes on every day, which M2.8's
  reproducibility forbids; the commit's own date is fixed by the commit.

## Consequences

- `atomos-version` (a leaf every program may link, PID 1 among them) and
  `atomos-revision` (only ever a build dependency) are §5's twenty-eighth
  and twenty-ninth crates; the fuzz target `write_directives` feeds what it
  says to Cargo, and gitoxide fuzzes its own readers.
- Every program's bytes change with every commit, the initramfs's init
  among them: two builds of one commit are still the same bytes, two of two
  commits differ by the line they say.
- A developer's checkout with untracked files it has not ignored builds
  `-dirty`; what a clone should ignore for itself alone belongs in its
  `info/exclude`.
- The programs an image carries -- `atomos-init` among them -- are named by
  their own lines, not by the record's `commit`, which is the builder's;
  nothing yet compares the two.
