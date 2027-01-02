# 0159 -- One engine for every graph atomos reads

**Date:** 2026-12-21 · **Status:** accepted 2026-12-20 by the owner's voice
(~23:55: "one dependency model for all of atomos, used globally"; the
research `dependency-model.md` and its lab presented and approved, Q1
answered: `people` is required); the crate, its vocabulary, its algorithms
and the first places that read it the implementer's, within it ·
**Paragraphs:** §5, §13 · [measurement
0146](../measurements/0146-the-dependency-model-s-engine.md) · roadmap
M3.107, M3.110

**Amended 2026-12-22** (architecture review round 2, finding F2; roadmap
M15.76, the implementer's): the closure moved out of the modules' build
script into `atomos-epoch`, and every epoch of the workspace is derived by
it -- the modules', the engine's (a kept step, a block, an index table, a
rescue shell, a recipe's result, a test image) and the scan's reduced
form, whose hand-raised form number is gone. *(Amended 2026-12-24,
D-20261224-1352: the boot image carries no rescue shell any more, and the
engine keeps none.)* One reading for all: a kind
of result names the modules of its crate whose code makes it; the epoch is
the modules they reach, transitively -- by `crate::` and `super::` paths,
read by a lexer so that a string or a comment decides nothing, and by an
`impl` one module writes for another's type or trait, which reaches back -- the
crates those modules' code names, and every crate beneath them by the lock
and the manifests. Of each crate of the workspace, every file it compiles:
its `src/`, `data/`, manifest and build script, and what its source
includes from elsewhere in the repository; a file's path and bytes are
each a framed field. The workspace's own manifest and the toolchain it
pins are in every epoch. *(Amended 2026-12-30, at the end of this record:
of a crate beneath, the files of its library's module tree, never its
program's; of the workspace's manifest, what can change what is
compiled.)* So are the features cargo resolves, which it
unifies across what one build links, so that a member no module reaches
can change what one links (the review of M15.76, finding 2): a build
script may run no program (§3), so the CI's driver, which runs cargo
already, reads `cargo tree` of each build root -- the workspace, the
workspace with its tests' dependencies, and each program whose build works
out an epoch -- and `cargo xtask features regenerate` writes each root's
feature set of every crate to `crates/atomos-epoch/data/resolved-features.tsv`
with the hash of the lock and every member's manifest it read. An epoch
takes the rows of each root that builds its crate, for the crate and every
crate beneath. The `deps` stage regenerates the file and fails a commit
whose file differs; a file written from another lock or manifest, a local
edit not yet regenerated, adds the hash of the lock and the manifests to
every epoch and a build warning naming the command -- sound always, exact on
every commit the gate admits. The generator and the check are Rust, the
driver's (decision 0200); the file is the repository's existing pattern for
generated output, checked in and held to its generator.
A module's foundation is the crates its own reach names, no longer every
crate the modules' crate links. The two paragraphs below on what the
foundation does not see and on the exception left in
`ci/data-places.tsv` are closed by it; they say so.

**Amended 2026-12-24** (block graphorder, roadmap M3.109 and M3.111, the
implementer's within point 1): **list scheduling** joins the analyses --
which node to start next by a priority of the caller's, the first of the
list that fits the resources free -- each named, so that a node asking
more than there is is refused with the resource it asks for -- either way
round, online (`Scheduler`,
told as each node finishes) and planned (`Schedule`, each node's work run
as one job server shares its tokens, a client's own token never taken
from it, beside the critical path and each resource's energy bound); the
critical-path rule (`bottom_levels`, HLFET) and a value carried back from
what waits (`carried`) work out the priorities. A list never reaches a
node on a cycle, and a schedule names the cycle as the order does.
`Graph::of_edges` makes a graph of plain edges, with nothing in it to
refuse. Three more places read the engine: the
build's step order (decision 0022's key, every cycle named by its shortest
way round where the hand-written walk followed one), the network plan's
links (what stands on what, refused round with every link named, and the
order the Network Manager makes them in, a plan in that order a type of
its own, `OrderedPlan`, the only one the manager takes), and the order a configuration's
accounts are made in, one closure for `validate` and the build.

**Amended 2026-12-25** (the coordinator's ruling on the review of block
digestconstruction, roadmap M4.134; *Left*, "The digest guard"): the
guard is construction, with one part that remains a rule over the source.
Every SHA-256 is made by `atomos_cryptography::digest`'s constructor of
what it is of -- `content`, `standard(Standard)`, `shared(Shared)` or the
framing -- and a signature's SHA-2 by `Sha2::of(SignatureFormat, ..)`;
Clippy refuses every other way by rows of `ci/owners.tsv`, and RustCrypto's
`sha2` outside the manual's toolchain is refused by the register of
cryptography's dependents, `ci/cryptography-dependents.tsv`, whose one row
for it is `mdbook-html`'s (a second `ci/owners.tsv` row for it was dropped
on 2026-12-27, the coordinator's ruling, as a second guard);
`ci/digests.tsv` and its rule are deleted. **The part that remains:** the
`lint` stage's rule of §13 digests still finds a length fed to a digest by
hand outside the framing, `.update(&(x.len() as u64).to_le_bytes())`. The
reason: a content digest takes a value's bytes as they come -- a file read
in pieces, a package as it arrives -- so no type can tell those bytes from a
length written into them by hand, which is a second framing of a name
(§5a); the finding names that one shape, lists no exception, and spares
only the framing's own file.

**Amended 2026-12-26** (the coordinator's ruling on folding block
digestconstruction over the release index and S3, roadmap M4.134): a
digest a signed statement pins is SHA-512 (REQ-SIGN-95) and of a type of
its own, `digest::Pinned`, made by `Pinned::of` in the release timestamp
alone, which `ci/owners.tsv` grants. S3's protocol checksums (`Checksum`,
decision 0348) stay OpenSSL's digests by their names, compared with the
peer's and never trusted. The other outside formats the workspace's
digests follow are named as the rest: `Standard::AwsSignatureV4`,
`SignatureFormat::Ecdsa` (a TPM key's curve) and `Shared::K3sJoinToken`.

**Amended 2026-12-29** (the coordinator's ruling on the review of block
lockclosure, roadmap M0.641, finding 1; decisions-r11 R11-9): the CI's
driver reads cargo's graph on this engine too. `atomos-graph` depends on
`thiserror` alone and does no I/O, a leaf in decision 0200's sense, and
joins the driver's leaves by 0200's amendment of the same day. The
driver's walks over cargo's edges -- what a crate's test build is built
from and what its library ships, as cargo builds them, the reverse of it,
and the members two resolved graphs differ for -- are `Graph::closure`
over the relations an edge is read as: one cargo declares under a normal
section or a build script's `Requires(Hard)`, the crate does not build
without it; one under development alone `Requires(Soft)`, the crate
builds without it and its tests do not (`atomos_ci::deps::closure`). The
affected selection, the judging of a red against its base and what only a
test may build in read them there, and no closure of cargo's graph is
written in the driver. What a program links into its bytes -- its normal
edges alone, no build script's or procedural macro's, for its licences
and its sanitizers' bindings -- is another relation, read where it is
asked.

## Context

atomos reads many graphs, and each was a walk written for its place. On
develop the dependency-model research counted 24: five topological sorts,
five different ways of reporting a cycle, eleven hand-written closures. The
module registry ordered its modules by Kahn's algorithm a round at a time
and reported a cycle as an unordered set; three of its callers asked for
that order with `unwrap_or_default()` and went on with an empty list when
it failed. The modules' build script closed each module's reach with a DFS
of its own, and hashed a hand-kept list, `FOUNDATION`, of the crates whose
source changes what a module produces: the twelve its manifest names, held
to them by a test that read the list's literals -- but none of the six
beneath them, none of the tables those crates compile in, no version of a
crate from a registry, and `atomos-oci`, which a build of the modules
does not link (its tests do). The order the modules run in was restated
by hand in a test, `ROUNDS`.

The research measured four engines on a generated project of 96,460 nodes
and 320,632 edges: a std-only library, Datalog in ascent (sequential and
parallel) and crepe, and CP-SAT for scheduling. The std-only library was
8 to 500 times as fast and used a twentieth of the memory, and it alone
gave the same output order in every run; the Datalog engines' parallel
modes changed the order from run to run, which a plan signed by its digest
(Q-358) cannot have.

## Decision

1. **One crate, `atomos-graph`.** A leaf that depends on nothing of this
   project and does no I/O. Nodes are of the caller's own type -- a
   module's name, a project's enum of kinds -- so that one engine serves
   the repository's graphs and a project's.
2. **Named relations, each with its algebra.** Every edge says its
   `Relation` -- `Requires(Hard|Soft)`, `OrderedAfter`, `Uses`, `RunsOn`,
   `LocatedAt`, `PoweredBy`, `UplinkedVia`, `HasMember`, `Contains`,
   `BuiltFrom`, `Reads`, `Observes` -- and the reason it was drawn. Every
   relation points from what depends to what it depends on, a group to its
   members among them, so that any walk runs one way. Each analysis names
   what it reads: an order follows `Relation::orders`, the structure
   function `Relation::carries_failure` and the groups' members.
   `Observes` is followed by neither: it is the one relation that may
   point upwards in the layers (research §4.1).
3. **The analyses of this slice.**
   - *Order in levels*: each node one level after the last of what it
     depends on, each level in the nodes' own order -- a total order, and
     what may run side by side read off it.
   - *Cycles with reasons*: each strongly connected component (Tarjan's,
     iterative), the shortest cycle through its first node as the edges
     that make it, each with its relation and reason, and apart from them
     what only waits for a cycle.
   - *Closures and chains*: what a node reaches either way, and the
     shortest why -- "pulled in because".
   - *The structure function* of a coherent system (Barlow and Proschan):
     series relations fail at once, a group of `k` of `n` while it has
     `k`; nested to any depth, one failure propagated by counters and
     undone by a log. *Minimal cut sets of order one and two*, the pairs
     tried only where both degrade a group and together exceed what it
     spares -- every other pair proven to add nothing.
4. **Deterministic to the byte.** A node's handle is its rank in the
   nodes' order and every walk visits edges in theirs; the same graph
   gives the same answer however it was handed over.
5. **The first places read it.**
   - The module registry is made whole -- `Registry::new(modules)` -- and
     refused whole: a duplicate name, an `after` list that names a module
     that is not there (the graph's own refusal, said beneath the
     registry's), and lists that go round, each named by its shortest way
     round. A registry that exists has its order, so `ordered()` cannot
     fail and nothing passes over a failure: the three
     `unwrap_or_default()` callers, the plan's error for an unorderable
     registry and its test went with it.
   - The registry's `rounds()` is `levels()`, the engine's word, and an
     `after` cycle's way round its `path`.
   - `ROUNDS` is a golden file (`tests/golden/registry/levels.txt`, by the
     registry's `levels()`), first written as the hand-kept constant said
     it, so that the test proved the order unchanged.
   - The modules' build script derives its foundation: one closure, by the
     engine, over the lock's packages and what each depends on
     (`atomos_cargo::lock::read`), a crate of the workspace taken only at
     what its own `[dependencies]` name (`atomos_cargo::manifest::read`),
     since the lock lists its tests' and build script's crates beside them.
     A crate is the workspace's when the workspace's manifest gives it a
     `path` -- in `[workspace.dependencies]`, or in `[patch]` for another's
     crate patched in -- never by its name. Of such a crate its `src/` and
     `data/` are hashed -- eighteen crates (`atomos-graph` among them now)
     and three tables; of a crate from a registry, its name, version,
     source and checksum as the lock pins it -- 63 of the lock's 301, so
     that the desktop's new GTK binding costs the modules' cache nothing.
     Both lists are in the generated file, and a test holds them to the
     crates the manifest names. Each module's reach is closed by the same
     engine. `atomos-oci` leaves the foundation: the modules do not link
     it.

## Not chosen

- **A Datalog engine in the product** (ascent, crepe): slower by one to
  three orders of magnitude, 0.4 to 0.9 GB where the library takes 17 MB,
  non-deterministic in parallel, and unable to count inside recursion,
  which k-of-n needs (measurement 0146, the research's lab).
- **petgraph**: a general graph library brings neither named relations
  nor the k-of-n structure function nor cut sets, and its algorithms'
  tie-breaks are its storage order; the parts atomos needs are a few
  hundred lines that are atomos's to hold to determinism.
- **Incremental recomputation**: measured at 9 to 33 ms against 36 to
  41 ms for the whole, with identical output; not worth the machinery.
- **One graph of everything**: the research's warning -- "needs" is not
  "starts after", "runs on" is not "one of k". One store and one
  vocabulary, but separate relations, each analysis naming its own.
- **`cargo metadata` and rustc's dep-info for the foundation** (the
  research's one reading, DM-c): a build script cannot run cargo without
  recursing into the build that runs it, and the dep-info of the crates it
  links is written after it ran. The script reads the manifests and the
  lock, which the workspace keeps in one form and the readers refuse in
  any other (a dependency table of another shape, a dependency renamed or
  taken by its path in a crate's own manifest, a lock table of another
  kind); both readers are fuzzed (`read_cargo_manifest`,
  `read_cargo_lock`). It is one more reading of the crate graph until DM-c
  makes the xtask's the one, and the foundation is then checked against
  it.
- **A literal crate list kept beside the derived one, checked equal**:
  written twice. The derived foundation replaces it; the literal reading
  check of `ci/data-places.tsv` does not see a derived place, and the list
  says so in a comment rather than in an entry that names no literal.

## Consequences

- A new graph in atomos is built with `atomos_graph::Builder` and read by
  its analyses; a sort, a cycle report or a closure written for one place
  is a finding (research rows DM-b ff.); the CI's driver among them,
  whose cargo graph is built on it since `atomos-graph` is among the
  driver's leaves (amended 2026-12-29).
- What remains of the research's engine row is its own: the canonical
  form, its digest and reader with a fuzz target (M3.108), and list
  scheduling with the critical-path bound (M3.109). The other places --
  the engine's step order, the network plan and manager, the resolver and
  the installed package graph -- move onto it in M3.111.
- A change to a crate a module's code reaches -- the crates it names and
  every crate beneath them -- to a table such a crate compiles in, or to
  the version of a registry's crate beneath, is a new epoch for that
  module's cached results (amended 2026-12-22: the foundation is each
  module's own, no longer every crate the modules link); a version bumped
  of a crate it does not reach is not.
- **What the foundation does not see** (closed 2026-12-22): a file a crate
  compiles in from outside its `src/` and `data/` -- `include_str!` of a
  path elsewhere in the repository, as atomos-config's desktop schema reads
  the manual's `SUMMARY.md` -- was in no epoch. The epoch now follows
  every `include_str!`, `include_bytes!` and `include!` of a crate's
  production source to its file, and stops the build over one of a form
  it cannot follow and over a `#[path]` module, which no production source
  has. A file the crate's build script writes (`OUT_DIR`) is made of the
  build script and the crate's own files, which are in; the crates a build
  script links as build dependencies are not, and no build script of the
  workspace makes a result's code from one today. rustc's dep-info is not
  needed for it.
- **The exception left in `ci/data-places.tsv`** (closed 2026-12-22): the
  modules' and the engine's build scripts each had an entry there for the
  other crates' sources they hashed, ending "when the build scripts' epoch
  code is the build-dependency crate of 5d rule 8 (finding S23) and asks
  that crate's own source rather than a path into it". The first half is
  met: the code is `atomos-epoch`, a build dependency. The second is met as
  far as a build script can: no build script names a place; each crate's
  directory is read from the workspace's manifest and the lock, and the
  files under it are what is hashed. Cargo hands a build script no other
  crate's source, so a path from the workspace's root stays; both entries
  are gone.

## Left

Both are named by the coordinator (2026-12-22, 14:50).

- **The release build's own unification.** Owned by 18-imageprograms.
  `ci/release-package.sh` and the effect stage build every program a
  release carries -- the Debian package's, the tools', the desktop's -- in
  one cargo invocation, and cargo unifies features across that selection.
  So the released `atomos` is compiled with a feature set that none of
  the resolved features' roots records. A release program that links no
  epoch can turn a feature on in a crate beneath an epoch which the
  workspace's root already has on, and then no row changes while the
  shipped program's code does (archreview-r9). The release set becomes a
  root of the generator, read from the one table of the programs an image
  and a release carry, which 18-imageprograms makes. Today that set is
  spread over three lists, two of them in bash, and a reader of those
  lists now would be a second home for the set that the table then
  deletes. The root comes with a test of the case above: a release
  program turns a feature on beneath an epoch that the workspace already
  has, and the released program's epoch changes. Neither an interim
  reader nor a separate build of each program is part of this record: a
  separate build would compile the shared crates under other feature sets
  than the effect stage tested, and would be a second way of building the
  release.

  **Amended 2026-12-25** (releaseroot; archreview-r9 R9-3, r16 R16-4, r37
  R37-7; the coordinator's ruling on R9-3, "the release set becomes a root,
  read from 18-imageprograms' table"): built. 18-imageprograms' table had
  landed, so the set is read from it as this record asks, and from nothing
  else: `atomos_ci::release::set` derives it from the command line (the
  package the Debian package is), the table's programs `beside` it and the
  Desktop's of the release profile (`crates/atomos-programs/programs.tsv`),
  and each package declaring `host = "release-tool"`, every manifest read
  by the one reader of Cargo's files. `cargo xtask features regenerate`
  records what cargo resolves for exactly that set, in one invocation, as
  the root `release` of `resolved-features.tsv`, and writes the set beside
  it (`crates/atomos-epoch/data/release-set.tsv`); the deps stage holds
  both to the tree, and the effect stage and the release step build the
  set's packages from that file alone (`ci/release-flags.sh`'s
  `release_package_arguments`), each other profile's Desktop programs in
  an invocation of its own. The test of the case above is the metamorphic
  one in `atomos-xtask`'s `tests/features.rs` (REQ-CI-784). Whatever later
  changes where the table or the set is read from keeps the root's name,
  `release`, which `atomos_ci::release::held` refuses to sign without.

  **Amended 2026-12-25 again** (releaseentry met releaseroot, the
  coordinator's ruling of 14:48): the set is built by one command, `cargo
  xtask release programs` (decision 0318), a cargo build a profile, and so
  holds every program a release builds with its profile -- the compositor
  with its own, `release-compositor` -- its directory and whether it
  carries a settings schema; `release-set.tsv` writes those columns. The
  root `release` stays the release profile's one invocation, byte for byte
  as before: `atomos_ci::release::set::together` takes the set's programs
  of that profile alone, and the compositor, built in an invocation of its
  own, is no part of it. The shell's steps build nothing of the set: they
  read the file (`ci/release-flags.sh`'s `release_set`), and the entry
  point's `--list` and the functions that built from the file are gone.
  The tests `the_written_set_holds_the_compositor_with_its_profile_and_the_root_holds_none_of_it`
  (atomos-ci's `release::programs`) and
  `the_set_is_the_command_line_beside_it_the_tools_and_the_desktop_each_with_its_profile`
  (`release::set`) turn red where the compositor leaves the file or joins
  the root.
- **The digest guard.** Its own brief, 05-digestconstruction, which comes
  after this one. The guard that every digest key goes through the one
  framing is a scan today, a pattern over the source with `ci/digests.tsv`
  as its list of exceptions, in `ci/legacy.sh`. That is against decision
  0200 (new checks in Rust only) and against the rule that no check proves
  an absence (archreview-r8). It becomes construction: one named
  constructor per class of digest in `atomos-cryptography` (content, a
  named standard, a name another program shares), clippy's
  `disallowed-types` and `disallowed-methods` refusing the raw hash
  outside it, and `ci/digests.tsv` and the legacy block deleted.
  Built 2026-12-25 (block digestconstruction, roadmap M4.134), with one
  part left a rule over the source: see the amendment of 2026-12-25 above.

## Amended 2026-12-28: the resolved features are derived where a tree is put together

The resolved features are a derived file (decision 0252, amended
2026-12-28): a merge keeps ours's copy, a fold runs `cargo xtask derive` as
its last step, and the landing queue is to run it on each candidate
(01-landqueue, not built yet). The deps stage's check of the file is now
the job `derived`, held to every derived file by `derive --check`; it still
fails a commit whose file differs, in every tier, with the change and the
command that writes it, until the landing queue's derive step relaxes it in
the same commit (the coordinator's ruling of 2026-12-28). What the file is
and how an epoch reads it are unchanged, and a stale file stays sound as
above: an epoch takes the hash of the lock and the manifests themselves,
and a build warning names the command. The release set beside it is not
derived: a stale one would change what the release builds, not only how
much a cache keeps, so it is judged, never taken stale -- `cargo xtask
features check`, in the same job, holds it alone (the coordinator's ruling
of 2026-12-28).

## Amended 2026-12-30: of a crate beneath, its library; of the workspace's manifest, what it can change

Block epochlinked, roadmap M15.154 (buildspeed-r1-7, simpler-r9-2). What
this record's first amendment says an epoch takes in of each crate of the
workspace, "every file it compiles: its `src/`, `data/`, manifest and build
script", is narrowed to what a crate that links it compiles, and its
guarantee is unchanged: an epoch never serves a result made by other code
than the code that runs now.

- **Of a crate beneath, its library's module tree.** A crate beneath an
  epoch is linked as a library, and a crate that links a library compiles
  its root -- `src/lib.rs`, or the `path` its manifest's `[lib]` names --
  and the file of every module declared beneath it, as rustc finds them
  (`x.rs` or `x/mod.rs`, under each inline module a declaration is in),
  and what those include; never the program's root, `src/main.rs`, nor a
  module only the program declares, nor a file no module declares. So the
  epoch reads that tree and nothing else of `src/`: an edit of
  `atomos-init`'s `main.rs`, PID 1's program, moved the engine's and the
  modules' epochs and ran all 41 steps of the office gateway again (332 s,
  925 CPU-s, and 2.8 GB more in the cache, against 6.8-8.8 s;
  buildspeed-r1-7), though the engine links its library alone. A module
  declared behind `#[cfg]` is read whatever a build turns on; one whose
  file is not there adds none, and the directory its file would be in is
  watched, so that the file once written is read. A file `include!`
  compiles in is read as the including file's own text, what it includes
  with it; a module whose file a build may look for elsewhere -- one a
  `#[path]` or a `#[cfg_attr]` gives a path, one declared in a file
  `include!` compiles in, or one a macro declares -- stops the build and
  is named, as a `#[path]` module did before. The crate's own modules,
  whose results the epochs are, are read the same way, from the root of
  its library; its `data/`, manifest and build script stay in, as before.
  What holds the guarantee: no kept result embeds or runs a program of a
  crate beneath -- the steps, blocks, index tables, recipes, test images,
  the scan's reduced form and the realisers' results, each shown in the
  block's report: atomos's programs are laid after the steps, the
  initramfs is made every build and kept by nothing, and the test image is
  named by the image it is made from and the programs its layer adds.
- **Of the workspace's manifest, what can change what is compiled.** The
  manifest is taken in its canonical form -- every value it sets, in one
  spelling, so that a comment, spaces and the order of tables and keys
  move nothing -- without what says only which crates the workspace has,
  where they are, or which lints it denies: `[workspace]`'s `members` and
  `exclude`, the `path` of an entry of `[workspace.dependencies]` and its
  `version`, which Cargo only holds the crate at that path to (an entry of
  those alone left out with them), and `[workspace.lints]`, which changes
  what is refused, never what is compiled. It is a list of what is left
  out, so that a table Cargo grows is taken in until it is shown to change
  nothing; the profiles, `[workspace.package]`, `resolver`, a registry's
  crate's entry, its version among it, and a path entry's other keys stay
  in. A member's manifest still reaches every epoch it can change through
  the features cargo resolves, and whole while the resolved features are
  not written anew; a crate's place reaches an epoch through the path of
  each of its files. 137 of the 170 commits that touched the root manifest
  in the week to 2026-12-29 changed only those (simpler-r9).
- **An epoch is a key of parts**, as a recipe's key is
  (`atomos_recipe::key`): the package version, the code of the crate, each
  crate of the workspace beneath, the manifest, the toolchain, the lock's
  registry crates and the resolved features, each a framed SHA-256, and
  the epoch the framed SHA-256 of them. A build's record keeps the parts of
  the epochs its steps were kept under, so that a step run because an
  epoch moved says which epoch and which part -- "its crate `atomos-init`
  changed" -- apart from a step that changed (REQ-ENGINE-11).

## Amended 2026-12-31: the resolved features keep their inputs line, and the fuzz targets' lock is derived

The brief 03-derivedrest (the study qualityconcept A5, roadmap M0.798)
asked to drop the resolved features' `inputs` line, the hash of the lock
and the manifests the file was written from, and to write the file in the
release tier alone if no program read it outside the release. Both are
left: the build scripts of the cache epochs read the line at every build
(`atomos-epoch`), and it is what keeps a stale copy sound as above -- an
epoch takes the lock and the manifests themselves where the line is not
theirs. The file is read by every build, so it stays in the tree, derived
where a tree is put together; 171 of the last 300 commits that changed it
changed that line alone, which the merge that keeps ours's copy and the
derivation after it already take off the lanes' diffs.

The fuzz targets' lock, which the deps stage held to the workspace's
versions by comparing the two locks (C-DEPS-2), is derived from the
workspace's lock instead (`cargo xtask build derived`): every package
the two share at the workspace's version, cargo's resolution kept for the
packages the fuzz targets alone use. It is derived in part (decision 0252,
amended 2026-12-31): its merge is the locks' driver, and the derivation
runs after it. The deps stage's job `derived` holds it to its derivation
in every tier, as it holds the resolved features.
