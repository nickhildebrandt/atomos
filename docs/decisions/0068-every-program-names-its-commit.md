# 0068 -- Every program names its exact version and commit

**Date:** 2026-12-13 · **Status:** amended; accepted 2026-12-13, an
implementation detail the developer session decided for the release step's
identity check (roadmap M2.11); amended the same day after its review -- a
stated commit held to the repository, untracked files, `--from-record`'s
rule -- and renumbered from 0065, which the TPM vault's decision holds;
amended again the same day by the owner's decision that gitoxide reads the
repository, not a reader of atomos's own, and on 2026-12-14 after QA's
findings on what the build script watched and the security review's on the
clone's configuration (see Alternatives); **amended 2026-12-20 by the
owner's decision** (research `build-identity-without-gix`, roadmap M2.15):
the tooling computes the revision with Git itself and states it, the build
reads the statement alone, and gitoxide leaves the workspace -- the rule
that "stating vouches for nothing" is reversed: the tooling vouches, by
computing the statement itself and refusing another; **amended
2026-12-25** (roadmap M2.7, Q-328): the tooling states the compiler too,
`ATOMOS_TOOLCHAIN`, which every record names and `--from-record` holds the
atomos that builds to; **amended 2026-12-28** (roadmap M14.64,
D-20261227-1912-7): no manual pages, so no day compiled apart from the
line; **amended 2026-12-28 by
[0409](0409-what-a-window-can-do-a-command-can-do.md)**: a compatible
command's `--version` says `NAME (atomos) VERSION` on its first line and
this record's line on its second · **Amends:**
[§5](../../CONTRIBUTING.md#5-workspace-and-dependency-direction) (two
crates), the record of a build ([the manifest](../build/manifest.md)) and
`--from-record` ([Q-328](../QUESTIONS.md)); Q-423 and Q-491 as amended
2026-12-20 · **Paragraphs:** §3, §5, §13 · **Amended by:** the owner's
decision of 2026-12-20 (research `build-identity-without-gix`, roadmap
M2.15: the revision computed by Git and stated, gitoxide gone); the block
of 2026-12-25 (roadmap M2.7, Q-328: the compiler stated and recorded); the
owner's D-20261224-1426 (roadmap M9.86: the commit's time to the second);
the owner's decision of 2026-12-27 19:12 (D-20261227-1912-7: atomos has no
manual pages), built by roadmap M14.64 on 2026-12-28;
[0409](0409-what-a-window-can-do-a-command-can-do.md) (a compatible command's first line)

> **Amended 2026-12-28** (the owner, 2026-12-27 19:12, D-20261227-1912-7;
> built by roadmap M14.64): atomos has no manual pages, so `atomos
> __manual`, and the day it dated them by, are gone. The build script
> compiles `atomos-version` with four values -- the line, the commit, and
> the compiler's release and commit -- and the day is said inside the line
> alone: `atomos_version::DAY` and `ATOMOS_VERSION_DAY` are gone. Of the
> refusals of an unknown commit the Alternatives name, the release
> pattern's and `--from-record`'s remain. Where the text below names the
> day as a value of its own, or `atomos __manual`, it is the record of its
> day.

> **Amended 2026-12-28** by [decision 0409](0409-what-a-window-can-do-a-command-can-do.md)
> (the standard's CLI-165): a program compatible with another's -- the
> commands domain's GNU-compatible commands, `trash`, `xdg-open`, `lp` --
> answers `--version` with a first line in its reference's form, `NAME
> (atomos) VERSION`, the version after its last space, atomos named as its
> package and never its reference's; this record's line, with the commit and its day, follows on the
> second. Every other program says the one line below.

> **Amended 2026-12-27** (roadmap M9.86, the block inputmoments; the
> owner's D-20261224-1426, that an atomos's programs are dated by their
> commit's time): **`ATOMOS_COMMIT_DATE` states the commit's time, not its
> day.** `ci/revision.py` states the committer's time at UTC to the
> second, `YYYY-MM-DDTHH:MM:SSZ` (RFC 3339 with `Z`), from the commit's
> timestamp it already read; `atomos-revision` takes that form alone --
> a digit at every place but the hyphens, the `T`, the colons and the `Z`;
> the bare day is refused, saying the form -- and the build script of
> `atomos-version` compiles it in whole: the line every program says names
> the commit and its time as stated, `atomos 0.1.0 (<commit>
> 2026-12-13T08:15:42Z)`, so that what a program says is still exactly
> what the tooling stated, and `ci/release-identity.ere` takes the time;
> `atomos_version::COMMITTED` (`ATOMOS_VERSION_COMMITTED`) is the time, a
> fifth value beside the four the amendment of 2026-12-28 names (laid
> after it: no day part is compiled in). The docbuild stage's identity check holds the statement and
> each program's line to Git's time to the second. The reason: the
> project's lock list (roadmap M9.78) gives the atomos that builds a moment
> of its own, `atomos.project.lock`'s `atomos <commit> <moment>` line, and
> takes it from this statement; the day alone dated every commit of a day
> alike. Where the sections below say the statement or the line is the
> commit's day, read its time; the form is still all the build holds it to
> ("The day held to the calendar in the build" stands for the time).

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
was not shown to be that commit, and the day the commit was made, at UTC;
or `(unknown)` where no revision was stated. The version is said either
way, so that the line is never empty (the owner, 2026-12-20).
`atomos --version` and `-V` say it through clap; `atomos-testd`,
`atomos-keyring`, `atomos-dyndns`, `atomos-pools`, `atomos-update`,
`atomos-feeds` and `atomos-ingress` say it to `--version` (the stub
`atomos-installer` did too, until [decision
0156](0156-simplification-audit-first-measured-cuts.md) removed it),
their one argument; the desktop's apps in their About dialog; `atomos-init`,
which takes no argument -- PID 1's are the kernel's, and it never exits --
says it as the first line it writes to the journal, so that a boot's log
names the atomos that made its initramfs.

**Amended 2026-12-25** (kitprogram): the desktop kit's
`program::application` is the desktop programs' call of the one helper --
the application it makes answers `--version` by `atomos_version` for
every program whose application it is, which so need not link
`atomos-version` itself (§5d rule 2, C-MANIFEST-1).

**The commit is stated, never read by the build.** A build path runs no
external command and reads no repository (§3). The build script of
`atomos-version` reads two variables, `ATOMOS_COMMIT` and
`ATOMOS_COMMIT_DATE`, through `atomos-revision`, which holds them to their
form -- forty hexadecimal digits in lower case and `-dirty` or nothing;
four digits, two and two between hyphens -- both or neither. Neither is a
build nobody stated a revision for -- a plain `cargo build`, an editor's
check, a fuzz build, a crate's tests -- and it says `(unknown)` and builds;
one without the other, or either written otherwise, stops the build.
Nothing of the time or the machine a build runs on goes in: one statement
says the same on any machine on any day (§13, roadmap M2.8 and M2.10).

**The tooling computes the statement with Git itself.** `ci/revision.py
<checkout>` prints the two: the commit `HEAD` names, the committer's day at
UTC, and `-dirty` unless the working tree is shown, byte for byte, to be
that commit. Git reads its own formats -- every index version, packs,
reftable references, which gitoxide 0.91 does not read and which Git 3.0
announces as its default -- and Git's rule of ownership (CVE-2022-24765)
stands: another user's checkout is not read. It runs Git with every `GIT_*`
variable taken out of its environment -- a `GIT_DIR` or `GIT_INDEX_FILE` a
hook leaves would have it read another repository -- with no configuration
of the system's or of a user's (`GIT_CONFIG_GLOBAL=/dev/null`,
`GIT_CONFIG_NOSYSTEM=1`), so no `safe.directory` and no `core.excludesFile`
of whoever runs it counts, and with the keys of the repository's own
configuration pinned that would run a program or read outside the
repository: `core.fsmonitor`, `core.untrackedCache`, `core.excludesFile`
and `core.ignoreCase`. No command it runs runs a filter, a hook, a pager or
a signature's program: files are hashed with `--no-filters`, the commit's
time read with `--no-show-signature`.

**Only a working tree of its own repository is stated.** The checkout named
must be the top of the working tree Git finds there. A source tree unpacked
inside another checkout -- a release's archive in a home directory kept in
Git, whose ignore rules take everything -- would otherwise be stated as that
other repository's commit, clean, and match the release's pattern (the
independent review of 2026-12-20); such a tree has no revision to state,
and is refused, as the gitoxide reader refused a repository that disowned
the crate.

**Clean is exact.** A tree is its commit when (1) the index is the commit
by object names (`git diff-index --cached`), which also names a conflict
and an entry to be added; (2) every entry is in the
working tree as the index names it, reached through no link: a regular file
or a link as its mode says -- a submodule's directory is neither, a pipe or
a device is never opened -- the owner's executable bit as the mode says,
and its raw bytes, or a link's target, hashing to the entry's name through
`git hash-object --no-filters`, Git's own SHA-1 with collision detection --
each file named as an argument, byte for byte, never one a line, since
Git's reading of lines ends a name at a line break and trims a carriage
return from its end, and hashed another file where two names differed by
it (the review of 2026-12-20); and (3) nothing is in the working tree that the index does not track and
the repository's own `.gitignore` files and `info/exclude` do not ignore.
Nothing the index records is believed -- no time, size or inode, no mark of
`skip-worktree` or `assume-unchanged` -- and no conversion applies, since
the bytes on the disk, not their conversion, are what the compiler reads.
So no key or attribute of a clone has a differing tree read clean, where
`git status` follows them: `core.fileMode`, `core.symlinks`,
`core.checkStat`, `core.trustctime` and a racy write, `core.autocrlf`,
`core.ignoreCase`, the attributes `text`, `eol`, `ident` and
`working-tree-encoding`. A file nobody added counts, as `git status`
counts it and `git describe --dirty` does not: a source file a build script
hashes, a `build.rs` or a `.cargo/config` added and not committed changes
the bytes built. `ci/revision.py check` holds all of it on repositories Git
makes for each case: every way a tree may differ, each key and attribute
by which `git status` reads it clean (and that `git status` does read it
clean there, so that the case breaks something), ignored files and an empty
directory clean, a linked worktree, a reftable repository, no program the
configuration names run, nothing of the caller's environment or a user's
configuration read, names with a line break and a carriage return hashed as
they are, a SHA-256 repository, no repository, a tree unpacked inside
another checkout and a directory beneath a checkout's top refused. Each of
its guards was shown to fail a case when taken out (2026-12-20).

**The tooling vouches, by computing it.** Every ci entry point computes the
statement itself and refuses an `ATOMOS_COMMIT` or `ATOMOS_COMMIT_DATE`
already set that says otherwise -- `ci/revision.py` refuses it, so that a
value left in a shell, or carried to a build machine, never reaches a
build: `ci/run-all.sh` before its first stage, exporting the two for every
cargo it starts; `ci/release-flags.sh`'s `release_build_config`, which
every release build takes its arguments from -- the effect stage's,
`ci/release-package.sh`'s, the reproducibility check's second checkout's,
a rebuild's (decision 0115) -- as `--config env.ATOMOS_COMMIT` and
`--config env.ATOMOS_COMMIT_DATE`; the coordination's `vm-qemu.sh`, which
states the worktree's revision for the build machine and runs no test where
the release `atomos` built there does not say it; and the changelog's
"changes not committed", by the same judgement. The reproducibility check's
second checkout is made by `ci/revision.py witness`: the commit, given
every file of the working tree that differs from it and every file nobody
added that nothing ignores, copied rather than diffed so that no filter
runs, and held to state the same revision -- refused, saying so, where a
tree differs from its commit in its index alone, which no second checkout
is given. A statement gone stale between being
computed and being built is caught twice: `docbuild` asks
`ci/revision.py` again and holds every program to it, and
`ci/release-package.sh` refuses where cargo would compile anything anew,
which it does for any statement but the effect stage's. This replaces the
form of 2026-12-13, in which the build script read the repository and
"stating vouched for nothing": code in a tree cannot vouch for its own tree
-- whoever can write a clone's configuration can write its sources, and
`cargo build` runs them -- and what holds a release is decision 0115's:
the release's one build, computing the statement from the checkout of the
commit the provenance names and stage 3 tested, and a signer who checks it
(as amended 2026-12-24, D-20261224-0010: a release is built once).

**What the build script says to Cargo is safe to say.** The values it
compiles `atomos-version` with -- the line, the commit, the day -- come
from the statement, which `atomos-revision` takes only in its form: no
value can end a directive early, reach the terminal or put into the line
anything but a commit and a day. Its property tests and the fuzz target
`state_revision` hold that every line said is one of Cargo's, with no
control character, saying what was stated.

**The build script runs again when the statement changes, and for nothing
else.** It tells Cargo it depends on the two variables alone. An edit to a
file of the working tree no longer runs it, so an edit in a tree already
dirty builds no program anew -- measured on 2026-12-20 for `atomos-cli`
after touching `docs/QUESTIONS.md`: 3.35 s in debug and 126.6 s in release
before, nothing after. A new commit, or a tree turning dirty, is a new
statement and builds the programs that say it again, as before. Builds with
and without a statement in one target directory compile the programs anew
at each switch: a plain `cargo build` beside the pipeline's in one
`target/` pays it, an editor's `cargo check` does not (its units are
apart).

**A release is held to one pattern**, `ci/release-identity.ere`: the line a
clean build of any of the programs says -- its name, a version with or
without a pre-release, the commit and its day -- and neither a dirty one's
nor an unknown one's. The release step reads the file. The `docbuild`
stage builds every program that answers `--version` under the run's
statement and holds each to it; holds the statement, asked again, to Git --
the commit `git rev-parse HEAD`, the day Git's, `-dirty` exactly where
`git status` sees anything with no user's excludes file (in a clone whose
configuration weakens Git's comparison the two part, and the check fails
rather than passes); holds the pattern to the clean line and against the
dirty and the unknown one; and holds, from the output Cargo keeps of the
build script's last run, that it depends on the two variables and no file.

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

*Amended 2026-12-25 (buildrecord, roadmap M2.7, Q-328: the record names
the toolchain):* a third statement, `ATOMOS_TOOLCHAIN` -- the Rust release
and the compiler's own commit as `rustc -vV` says them, which
`ci/release-flags.sh` states for the release's build -- is held to its form
by `atomos-revision` and compiled into `atomos-version` beside the commit,
said by no `--version`. The record names it as `toolchain`, and
`--from-record` refuses a record of another compiler, or one stated on one
side alone, as it refuses another commit. The build script watches the
three variables and no file: the compiler's changes only with the compiler,
which builds every program anew whatever is stated. A dirty tree's own Git
tree is not stated beside its commit, though it would tell two dirty trees
apart: every edit would change it and build every program anew, which the
paragraph above rules out; a record of a dirty build stays taken with the
warning.

## Alternatives

- **`git` in the build script** (`vergen`, `git describe`): the simplest,
  and ruled out by §3's check -- a build path runs no external command, and
  an exception for a convenience is no reason (§15). It would also keep the
  build script watching the working tree, and every edit rebuilding the
  programs.
- **A reader of atomos's own in the build script** (this decision's first
  form, some 3,900 lines: refs, loose and packed objects, deltas,
  alternates, the index and its tree, a port of `wildmatch`, the walk):
  replaced the same day by gitoxide, after a review found the defects a
  reader of every on-disk format of Git keeps finding -- control
  characters from `gitdir` reaching the build script's `cargo:` lines, no
  ownership boundary on discovery.
- **gitoxide in the build script** (the form of 2026-12-13 to 2026-12-20,
  Q-423): the repository read by `gix`, with no object taken on its word,
  Git's ownership rule held again for `SUDO_UID`, the clone's filter
  drivers taken out and the walk's keys pinned, every tracked file hashed,
  and the script watching every tracked file by its path. Replaced by the
  owner's decision of 2026-12-20 for what it cost, measured: 82 of the
  lock's 512 packages (and 90 of the fuzz lock's 292), among them a SHA-1
  (sha1dc) and a zlib (zlib-rs) beside OpenSSL's and Debian's; 43 s of
  processor time for a clean build of `atomos-version`, against 1.4 s now;
  every edit to a tracked file in a dirty tree building every program that
  says the line again (3.4 s in debug, 127 s in release for `atomos-cli`);
  no reading of reftable repositories. Its second consumer, the chroot
  builder, never came: applications' Git sources are Debian's Git's
  (Q-209), and projects left Git (Q-491).
- **gitoxide with fewer features**: `["sha1"]` alone keeps 501 of the
  512 packages -- references, objects, configuration and gitoxide's
  protocol crates whatever the features -- and can no longer judge a tree
  dirty.
- **A reader of `HEAD` and the references of atomos's own, the dirty flag
  from a script**: the commit, not its day, which needs the commit object
  and so the hard half of a reader; the name and the flag from two
  moments; no reftable.
- **The build script holding `HEAD` alone to the statement**: catches a
  stale commit, needs a reader again, and fails on reftable.
- **The identity stamped into the programs after linking**: changes bytes
  after the effect stage tested them.
- **A build without a statement refused**: breaks rust-analyzer,
  cargo-mutants, the fuzz builds and a crate's own tests, for no
  protection the release pattern, `--from-record` and `atomos __manual`
  do not already give -- each refuses an unknown commit.
- **The day held to the calendar in the build**: which day the commit was
  made is the tooling's to vouch for, as which commit it is; the build
  holds the form the release pattern takes.
- **The statement taken from whoever sets it** (this decision's first
  form): a release step could state a commit over a modified tree, or any
  forty hexadecimal digits, and the line would pass the release's pattern.
  Now the tooling computes it and refuses any other.
- **Dirtiness by `git status`, or by the index's recorded stat data**:
  `git status` follows a clone's `core.fileMode`, `core.checkStat`,
  `core.autocrlf` and the attributes, each of which reads a differing tree
  clean, and believes a time and a size a file changed within one tick
  keeps; every file is hashed instead: 0.18 s for this repository's 3,590
  files, a clean clone with its files in the page cache (2026-12-20).
- **Untracked files ignored, as `git describe --dirty`**: a source file a
  build script hashes, a `build.rs` or a `.cargo/config` added and not
  committed would change the bytes under a clean identity.
- **Git's `safe.directory` exceptions honoured**: they live in a user's
  global configuration, which would make whether a tree is read at all
  depend on whose home the build ran in; a build of another user's
  checkout runs as its owner.
- **A date of the build**: changes the bytes on every day, which M2.8's
  reproducibility forbids; the commit's own date is fixed by the commit.

## Consequences

- `atomos-version` (a leaf every program may link, PID 1 among them) and
  `atomos-revision` (a leaf, only ever a build dependency) are §5's crates
  for the line; the fuzz target `state_revision` feeds the statement to
  what the build script says to Cargo.
- No crate of the workspace reads a Git repository at build time, and
  `deny.toml` bans `gix`, `sha1dc` and `zlib-rs` outright.
- Every program's bytes change with every statement, the initramfs's init
  among them: two builds of one statement are the same bytes, two of two
  commits differ by the line they say.
- A developer's checkout with untracked files it has not ignored builds
  `-dirty`; what a clone should ignore for itself alone belongs in its
  `info/exclude`.
- A plain `cargo build` -- the README's first build among them -- says
  `(unknown)`; `release_build_config`'s arguments state the revision, and
  the pipeline, the Debian package and `docs/building.md`'s release build
  take them.
- The programs an image carries -- `atomos-init` among them -- are named by
  their own lines, not by the record's `commit`, which is the builder's;
  nothing yet compares the two.
