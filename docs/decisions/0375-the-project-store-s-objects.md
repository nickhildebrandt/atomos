# 0375 — The project store's objects: blobs and trees named by SHA-512, the snapshot of what the build reads, checkout that loses nothing

**Date:** 2026-12-25 · **Status:** amended 2026-12-30 and 2026-12-31 (below); accepted
2026-12-25 -- the builder's (block
storeobjects, roadmap M9.38), under the owner's Q-491 (the project's own
store, 2026-12-16; no crate reads a Git repository, as amended
2026-12-20) and the coordinator's design under the owner's licence,
research `project-store.md` §6.1, §6.2, §8 PS1 and §9 P1 · **Paragraphs:**
§5, §5d, §7 · **Builds on:** [0349](0349-the-project-ledger.md) (the
replica `atomos.project.store` and the one name type),
[0307](0307-atomos-ledger-the-one-log-engine.md) (the store of write-once
keys), [0074](0074-the-cryptography-crate.md) (SHA-512 for the names of
what atomos signs) · **Amended by:**
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(2026-12-30, its one item: the register's directory withheld from every
version, as the replica is); the rest of the amendment of 2026-12-30 --
the files of a test's steps, the documents and dashboards the check
reads, a checkout's staging, sweep and resumption -- is this decision's
own, by the block projectstoreonledger and its reviews (below)

## Context

Q-491 made the project's own store the place of its history. Decision
0349 built the ledger, whose `version` entry names a tree by a `sha512:`
digest, and left the tree to this row: what a version holds, how it is
named, where its objects lie, and how one is written back into a working
directory. The research fixed the shape (§6.2): blobs and trees, the modes
the `files` module derives, names under the domains `atomos-store blob` and
`atomos-store tree`, a version holding exactly what the build reads with no
ignore file, and `validate` listing what nothing references. Its residual
risk P1 is the bar: "a VCS-like subsystem of our own: a bug can lose work".

## Decision

**The crate `atomos-project-store`** holds the objects, the trees, the
snapshot and checkout. It is of the build side: it reads sources with the
build's own reader.

**Objects.** A **blob** is a file's bytes or a link's target; a **tree** is
a directory's entries. Each is named by `atomos_statement::Digest` -- the
name every body a statement points at has (0349) -- `sha512:` and the
SHA-512 of its bytes framed under its kind's domain
(`atomos_cryptography::digest::framed_sha512`). An object is kept as its
bytes alone, **with no envelope**: the kind it is read as is the kind its
name is checked under, and the name of one kind never matches the bytes of
the other, so a header would say nothing the name does not prove, and one
more reader would have to be fuzzed for nothing. Objects lie in the
replica's `objects/` under their algorithm, the first two of their digits
and the rest (`sha512/ab/cdef...`), kept by the one log engine's
`store::Directory`: written whole to a staging file, synced and linked into
place, so that a write cut short leaves nothing under the name and nothing
is ever written over; what a writer cut off left staged is taken away when
the store is opened again. Every read checks the bytes against the name.

**A tree has one encoding.** A line for each entry, `<mode> <digest>
<name>` and a line feed, the names in the order of their bytes and each
once; the empty tree is no bytes. The modes are `file`, `executable`,
`directory` and `link` -- Git's `0644` and `0755` as the `files` module
derives them from the owner's executable bit
(`atomos_modulekit::sources`), a directory, and a link inside the project
-- so nothing an image is built from changes. A name is UTF-8 (the build's
reader refuses another), 255 bytes at most, never `.` or `..`, without a
`/` or a control character. The one reader, `tree::read`, takes that
encoding and nothing else, so every tree it accepts is written again as
the bytes it was read from and one tree has one name; it is fuzzed
(`read_store_tree`).

**The snapshot** is what the build reads, said once by the place that
resolves every input: the project's file and its machines', the lock list
where it is kept, every file a variable reads, and every source a machine
copies, a test lays or a test's request carries
(`atomos_config::inputs::read_by_the_build`, the
list `validate`'s third level checks, so that the check and the version
cannot list two things). Each is read by the build's reader of sources,
as the build reads it: one thing as itself, a link not followed; one file
with a link to it followed; a tree with its root followed and nothing in it.
A path is walked a name at a time, as the kernel resolves it
(`path_resolution(7)`): a link on the way is held, the walk goes on where
it leads inside the project, a `..` climbs from where the links before it
led, and at most forty links are followed (`ELOOP`). A link copied as
itself is held with what it leads to, which the build looks at. A source
outside the project's directory -- absolute and not below it, climbing out,
or reached through a link that leads out -- is refused at its place in the
configuration (amended 2026-12-31, below), and the survey refuses one too;
no version notes one.
A link the version holds leads inside the project, followed as the kernel
follows it, through every link on the way (`atomos_config::links`): a chain
of links each inside by its words can lead out, and is followed out. One
leading out where the build copies it as a link is refused, by its path.
The places beside the project's file it keeps of its own -- the replica,
the brake's records, the vault and the keys, every one but the lock list
the build reads -- are refused where an input reaches into them: secrets
and records never enter a version. So is a Git repository (Q-491:
atomos reads none), which a version therefore never holds and a checkout
never writes into.

**`validate` says what nothing reads.** Of every machine of a project, it
lists each file of the project's directory that nothing the build reads is
-- but for the withheld places, a person's own Git repository (research
§6.11) and the files Git reads from the working tree (`.gitignore`, which
`atomos init` writes, `.gitattributes`, `.gitmodules`) -- as a note,
`project-file-unreferenced`. Where no version of the project can be taken,
the note says why instead.

**Checkout** writes a version's tree into a working directory that was
taken from another version, or from none. Each path either version names is
as the version has it (left), as the version it was taken from has it
(replaced or taken away), or neither: a person's change. A path both
versions have alike is the person's whatever they did with it. The whole
checkout is planned first, every object it writes read and checked; one
changed path, a missing object, and the checkout writes nothing at all,
naming every changed path. What neither
version names is left alone, and a directory is taken away only where every
entry in it is the old version's own. The working directory is compared by
the same reader of sources the snapshot uses; a file is written whole
beside its place and put into it in one rename, synced with its directory,
at `0644` or `0755`, by the one way a file is replaced
(`atomos_syscall_process::replacement`); nothing is written through a link.
A file or a link the version replaces by a file or a link is replaced in
one rename, never taken away first, so that a checkout cut short leaves
each path as one version or the other has it, and a second run from the
same version finishes it; what changes kind is taken away first. A version
naming a withheld place, a Git repository or a link leading out of the
project -- followed through the version as the kernel would follow it --
is refused before anything
is written, so that no tree from elsewhere can write over the replica, the
vault or the keys, nor leave a link a later write would follow; and one of
more than 2^20 paths or 256 directories deep is refused, so that a tree
naming one subtree under many names cannot make a checkout walk without
end.

## Alternatives

- **An envelope per object** (`atomos-store blob <length>`, as Git's
  `blob <size>\0`). It lets a lone object be told apart without its name;
  the name already does that, by trying each kind's domain. Not taken: a
  second form to read and fuzz with nothing it alone proves.
- **A binary tree encoding** (lengths and raw digests). Shorter, but a
  second encoding beside the lines every statement atomos signs is written
  in, and unreadable by a person; the lines are canonical by construction.
- **Following every link a version meets.** A link copied as a link is a
  link in the image; holding its target as a file would make the version
  something other than what the build reads.
- **A partial checkout, writing what does not clash.** A working directory
  left half one version and half the other after a refusal is a state
  nobody chose. Refusing whole keeps the person's directory as they left
  it.
- **A list of the build's needs from the plan** (`atomos_engine::plan`).
  The `files` module is the one module that declares a need, from the same
  fields `inputs` reads, and the plan needs the module registry and the
  build's material; the input level is the place the brief and the research
  name, and it holds the tests' files too.

## Consequences

- The `version` entry's `tree` field (0349) names a tree of this form.
  Writing a version on `atomos publish` is M9.16's; history views M9.42;
  sync M9.40; merge M9.41; erasure and garbage collection M9.44.
- A blob is read whole into memory, as the build's reader reads every
  source. A streaming SHA-512 is the remedy where a project's sources grow
  past what that bears; nothing in a configuration directory does today.
- A link the build copies as a link -- the source of a copy, or inside a
  tree a copy walks -- that leads out of the project is refused by the
  check step too, naming the link and its target (the coordinator's ruling
  on the review, 2026-12-25): one rule, `atomos_config::links`, for the
  build and the version, so that a project that builds always has a
  version. A project that copied such a link -- none of the repository's
  examples, fixtures or test projects does but the check's own former case
  of a source link to a file outside, mended to one inside -- copies what
  it leads to into the project and links to it there. A tree reached
  through a link out of the project is refused at its place in the
  configuration (amended 2026-12-31, below).
- The app sources by `path:` of apps.md are not built; when they are, they
  are one more input of `read_by_the_build`, with apps.md's exclusions.
- A command variable's output is recorded by the build as it is today; what
  the program reads is not a version's (research §7: the `revision`
  variable's change is its row's).

## Amended 2026-12-30: on the ledger as it landed, on the admission register

Train D left this decision's block out of its landing on 2026-12-27, as
it stood on the ledger of 020ab0ab9c, which came back on the admission
register (0379) as the block ledgeronregister. It is taken onto that
ledger (block projectstoreonledger, roadmap M9.38); what it rests on,
as of this day:

- **The one name type** is still 0349's, `atomos_statement::Digest`:
  the project ledger's `version` entry names its `tree` by it, as 0349
  amended 2026-12-27 against 0379 has it. No second digest type is made.
- **The replica** is still `atomos.project.store` beside the project's
  file (`atomos_project_ledger::replica::ENDING`, by the one path the
  command line names it by, `ledger::replica_of`): its log lies in its
  `ledger/`, the objects in its `objects/`. What the replica trusts and
  the checkpoint it may not fall below are kept in the project's vault,
  not in the replica's directory (0349's mend of 2026-12-29), so no file a
  version could carry or a checkout could write says whom the ledger
  trusts.
- **The withheld places** are the replica, the admission register's
  directory `atomos.project.register` (0379), the brake's records, the
  vault and the keys: the register's log is the project's own as the
  replica is, so a source reaching into it is refused, `validate` does not
  list it, and a version naming it is refused before checkout writes
  anything.
- **A test's steps** (roadmap M3.152, a test written as a sequence of
  steps): every step that checks is a check of its own, claimed
  `tests:<name>/<number>`, and the files it lays and its request's file
  are what the build reads. `read_by_the_build` lists them through
  `Test::checks`, the one rule the claims come from, so that the version,
  the check step and `atomos test` read one list.
- **What the check reads beside the sources.** Since this decision a
  copy's security documents (0281), a service's dashboards (0278 §7), and
  a workload's dashboards and its image's security documents, named in
  the project's file, are files the check reads of the project. A version
  holds them: `read_by_the_build` lists a machine's,
  `read_for_the_project` the project file's, each read as the check reads
  it, a link to it followed; `validate` no longer calls them unread, and a
  version taken of a project that validates validates.
- **Checkout, as the self-review of this day found it.** A link
  replacing a link is staged under the replacement's prefix and 64 bits of
  the kernel's randomness (`atomos_syscall_process::temporary`), never
  under a name drawn from its own, which a person's path or the version's
  could hold and which was taken away unasked. What the version no longer
  has, or has as another kind, is taken away before anything is written,
  a directory's entries before it; what a checkout cut short there left
  of it -- nothing, or a directory holding a part of what it held, each
  entry as it was or itself in part taken away -- is the checkout's own,
  and a second run from the same version takes the rest away and writes
  the version's. A directory holding a name the version it was taken from
  never had is still a person's change, and refused.
- **The sweep, as the coordinator decided the review of this block,
  2026-12-31 01:23 (finding 1, option b).** A run cut short between
  staging a link and moving it leaves the staged link under its random
  name, which no later run would meet again. A checkout therefore takes
  away, in each directory both versions have, every link whose name is of
  exactly the staging's form -- the replacement's prefix and 16 lowercase
  hexadecimal digits, `atomos_syscall_process::temporary::is_random_name`
  -- and that neither version names. A file of that form, a link of
  another name and anything a version names stay as they are. Where such
  a link lies in a directory another version takes away whole, that
  directory holds a name its version never had and is refused as a
  person's change, until the checkout that was cut short is run again
  and sweeps it.

## Amended 2026-12-31: no source outside the project

The coordinator's ruling of 2026-12-31 on fileresources (roadmap M3.139,
REQ-RESOURCE-84), under the owner's D-20261224-1424-2 ("a configuration
takes no file from the build machine: files lie in the project"): a
source outside the project's directory -- an absolute path, one below the
directory as well, a `..` that climbs out, a link on the way that leads
out, a tree reached through such a link -- is refused at its place in the
configuration, before any build or version. This decision's note of the
outside copies a build read was a record of what the build did, never a
grant: `validate` no longer names one, and the survey keeps no list of
them -- `Selection::survey` refuses such an input (`Error::Outside`), as
the check has refused it first. No version's format held the list.
