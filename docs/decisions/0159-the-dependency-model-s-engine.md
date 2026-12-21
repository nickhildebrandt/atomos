# 0159 -- One engine for every graph atomos reads

**Date:** 2026-12-21 · **Status:** accepted 2026-12-20 by the owner's voice
(~23:55: "one dependency model for all of atomos, used globally"; the
research `dependency-model.md` and its lab presented and approved, Q1
answered: `people` is required); the crate, its vocabulary, its algorithms
and the first places that read it the implementer's, within it ·
**Paragraphs:** §5, §13 · [measurement
0146](../measurements/0146-the-dependency-model-s-engine.md) · roadmap
M3.107, M3.110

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
     (`atomos_epoch::lock::read`), a crate of the workspace taken only at
     what its own `[dependencies]` name (`atomos_epoch::manifest::read`),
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
  is a finding (research rows DM-b ff.).
- What remains of the research's engine row is its own: the canonical
  form, its digest and reader with a fuzz target (M3.108), and list
  scheduling with the critical-path bound (M3.109). The other places --
  the engine's step order, the network plan and manager, the resolver and
  the installed package graph -- move onto it in M3.111.
- A change to any crate the modules link, to a table it compiles in, or
  to the version of a registry's crate they link, is a new epoch for every
  module's cached results; a version bumped of a crate only other crates
  link is not.
- **What the foundation does not see**: a file a crate compiles in from
  outside its `src/` and `data/` -- `include_str!` of a path elsewhere in
  the repository, as atomos-config's desktop schema reads the manual's
  `SUMMARY.md` -- is in no epoch. No module's result depends on one today.
  rustc's dep-info names every file a unit compiled; the repository model
  that reads it (research DM-c) closes the gap.
- **The exception left in `ci/data-places.tsv`**: the modules' build script
  had an entry there for the other crates' sources it hashed, ending, as
  the engine's build script's still does, "when the build scripts' epoch
  code is the build-dependency crate of 5d rule 8 (finding S23) and asks
  that crate's own source rather than a path into it". The script now
  works its places out and names none, so the literal check has nothing to
  hold, and the entry is a comment; its end condition stands, and is this
  one: the reading goes when the epoch asks each crate's own source (S23),
  or when DM-c's one reading of the crate graph hands the places over.
