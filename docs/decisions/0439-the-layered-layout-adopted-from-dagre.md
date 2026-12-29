# 0439 -- The layered layout, adopted from dagre into `atomos-diagram`

**Date:** 2026-12-29 · **Status:** accepted · **Paragraphs:** §3, §4, §5,
§5d rule 47, §7, §11 · carries roadmap M14.52 part 3 (block
diagramengine3) · follows [decision
0314](0314-the-release-document-a-signed-archive-of-json-and-html.md)
section 7 (every diagram laid out by atomos's own engine, its layered
layout adopted from `dagre`; the owner's D-20261223-0742-9), [decision
0149](0149-the-event-loop-adopted-from-calloop.md) (adoption the one way
to take in another's code) and [decision
0159](0159-the-dependency-model-s-engine.md) (`atomos-graph`, the one
place for orders and cycles)

## Context

Decision 0314 section 7 has every diagram atomos generates laid out by
`atomos-diagram`, in safe Rust, with no external program and no
WebAssembly, and its layered (Sugiyama) layout -- zones and conduits,
services, backups, updates, failure domains, decision trees -- adopted
from the Rust port of dagre.js rather than written anew. The research
spike of 2026-12-23 had measured a layered layout of its own, correct but
about twice the area of Graphviz's and with flat fans of edges; closing
that gap alone was put at 12 to 15 days. dagre ports dagre.js's whole
pipeline -- network-simplex ranking (Gansner et al., 1993), crossing
reduction by barycentres, Brandes and Koepf's coordinates (2001),
compound graphs and edge labels -- in about 8,600
lines of Rust with 538 tests, cross-validated against dagre.js on
reference layouts.

0314 asked the adopting block two things before it adopts: that the
output is the same for the same input, and that the crate holds no
`unsafe`; and, since dagre's publisher changed between its releases, that
both sources be compared first.

The review before taking it in (block diagramengine3, 2026-12-29):

- **Provenance.** crates.io's `dagre-0.1.2.crate`, SHA-256
  `7a166e8da25772821025c6c965c8a43825ccdce2b60ab0386fa876ae884f0806`, is
  the file crates.io's index records. Its code is kookyleo/dagre-rs's tag
  `v0.1.1` (commit `ad891113d80f`, the 0.1.1 release, 25 commits by one
  author, the repository archived on 2026-07-28) but for two mechanical
  rewrites of the same meaning that clippy asked for, made in
  Actrium/supramark's `crates/dagre` -- a Git subtree merge of `ad891113`
  that keeps its history -- from which another account published 0.1.2.
  Every line's history is followed; the crate follows the release 0.1.2.
- **Licence.** Apache-2.0, atomos's own; dagre.js, which it ports, is MIT
  (Chris Pettitt), whose notice dagre does not carry and atomos does
  (§11, the crate's `ATTRIBUTION.md`).
- **Code.** No `unsafe` anywhere; dependencies `log` and, through a
  default feature that cannot be switched off, serde. Its tests pass (538
  unit tests, the cross-validation, one documentation test).
- **Determinism, measured.** 3,000 graphs generated from a seed -- cycles,
  loops, several edges between two nodes, edge labels, a cluster, all four
  directions -- were laid out twice in one process, in three processes
  and after other layouts had run: the same coordinates to the bit each
  time, and the same under every renaming of the nodes, whether it keeps
  their names' order or reverses it. The measurement found two hazards no
  run had yet met, both removed below: maps keyed through a hasher seeded
  at random per process, which dagre reads in an order it keeps beside
  them, and dummy nodes named from one counter of the whole process.

## Decision

1. **The layered layout is the module `layered` of `atomos-diagram`**,
   under the one drawing model, the one text measurement and the one
   geometric check (§5d rule 47: adopted
   code is merged into the crate it belongs to, never set beside it).
   `atomos-diagram`'s origin becomes `adopted`, with dagre 0.1.2 its
   upstream (C-ORIGIN-1); each file of `src/layered/` follows one file of
   dagre, listed in `ATTRIBUTION.md` and hashed in
   `ci/adopted/dagre.sha256`; the rest of the crate is its own.
2. **The same layout for the same figure, by construction.** The working
   graph's maps are ordered maps, an edge is keyed by its ends and its
   name rather than by one joined string, and each graph counts the names
   it makes for its dummies: no seed of a process and no layout that ran
   before reaches an order or a name.
3. **Cycles are found in one place.** dagre's search for a feedback arc
   set is not taken. The layout asks `atomos-graph`'s `Graph::order` for
   the order its edges make; where it reports cycles, the edge that
   closes each one -- the last step of the shortest cycle through its
   first node, the order of the nodes being the figure's own -- is turned
   round and the order asked again, until there is one. The edges turned
   round are turned back once the layout is done, their arrows pointing as
   the figure said.
4. **Trimmed to what atomos's figures use.** graphlib's algorithms
   (`src/graph/alg.rs`), its JSON form (`src/graph/json.rs`), the logger,
   the shapes other than the rectangle, and the options no figure sets --
   the rankers other than the network simplex, one alignment taken alone,
   a node set to the top or bottom of its rank, a label left of its edge
   -- are left out; the direction the ranks run in stays, the figure's to
   choose (`layered::Direction`), and so do the separations, which the
   house sets, and the margins, which no figure sets but dagre.js's
   reference layouts do. The clusters' steps -- the border segments, the
   parent dummy chains, the subgraph constraints and the clusters' sorting,
   the border nodes removed and the clusters' boxes -- and the label
   centred on its edge stay too, though `layered::lay_out` makes no
   cluster and no centred label yet: part 4 of M14.52 draws clusters and
   uses them, and the reference oracle reaches them today; part 4 is the
   day they are used or go (the coordinator's ruling of 2026-12-29). What
   is kept is held to atomos's
   standard -- no `unwrap`, the crate's errors, its names -- and owes
   dagre no compatibility (decision 0082).
5. **Drawn by three rules of atomos's own.** dagre gives each edge its
   slots; atomos draws it through them by passages (straight through a
   rank's band, slanting only in the gaps between bands), ports (each
   edge's own place on its node's side, at least the edge separation
   from the next, a node made broad enough for its ports) and slants (a
   gap made deeper where an edge would slant across it more than twice as
   far as it falls), so that no edge crosses a node or a label and two
   edges side by side stay apart. Three of the check's rules can still be
   broken, each until part 4 of M14.52, and REQ-DIAGRAM-44 names them:
   two edges run together between bands, where they cross at a narrow
   angle or run side by side -- measured on 20,000 generated zone graphs
   of one conduit between two zones, 8 (one in 2,500), and on 3,000 with
   conduits both ways and twice between two zones, the shape real zones'
   conduits take, 5 (one in 600) -- for which part 4 brings channels; a
   figure wider than its bound, as a figure whose ranks run across easily
   is, which nothing narrows yet; and a second self-loop on one node,
   which crosses the first loop's label.
6. **Its tests come with it.** Each upstream test of the interface kept
   is ported into the tests of the module that follows the file it tests;
   the 30 layouts dagre.js 3.0.1-pre made of dagre's cross-validation
   graphs are kept as a fixture, each layout the oracle of its graph's
   (`tests::reference` of `src/layered/mod.rs`); and atomos adds the
   metamorphic property that renaming nodes in the same
   order leaves every coordinate unchanged, and the geometric check on
   generated zone graphs -- unbounded in width and without self-loops,
   the other two exceptions of point 5 -- every rule held, the ports and
   passages included, but two edges running together between bands.

## Alternatives

- **Graphviz** (dot): refused by decision 0314 -- an external command at
  `atomos publish`, or `unsafe` to link it, and C that is not Debian's.
- **dagre.js through WebAssembly**: refused by decision 0311 (no
  WebAssembly in atomos).
- **A layered engine of atomos's own**, from the spike: 12 to 15 days to
  reach dot's quality, against an adopted pipeline whose every step is a
  published algorithm, tested against the original. It stays the
  fallback had the adoption failed either of 0314's conditions; it
  failed neither.
- **`dagre` as a dependency**: refused by §5d rule 47 (another's code is
  adopted or a dependency as published, and the work above -- ordered
  maps, the name count, atomos-graph's cycles -- changes it), and it would
  not meet §4's bar as published: it brings `log`, and its `json` feature,
  which pulls in serde, cannot be switched off -- with
  `default-features = false` the release does not build.
- **`dugong` 0.12.5** (Latias94/merman, MIT OR Apache-2.0), a second
  Rust port of dagre.js that keeps an order of its own and carries
  dagre.js's notice: found during the review, not taken. It follows
  dagre.js v2.0.2 (`ba986662`) rather than the 3.0.1-pre whose layouts
  are the reference kept here, it is published to serve merman's
  renderers, whose README says its interfaces are no product of their
  own, and it brings a second crate of graphlib and `rustc-hash`; 0314
  had named `dagre`. Whether its later fixes are worth reading by hand is
  part of watching dagre.js below.

## Consequences

- `atomos-diagram` depends on `atomos-graph`; no package from outside the
  workspace is added to either lock.
- dagre is watched as every adopted upstream is: an advisory against
  0.1.2 fails the `deps` stage, and a newer release that changes a file
  followed is a dated work item. dagre.js's own fixes after 4713b59 reach
  atomos only through dagre's releases, or are read by hand where dagre
  does not follow them.
- The layered layout's quality beyond dagre's -- edges routed in channels,
  clusters inside layered graphs, the width bound, many edges and loops --
  is part 4 of M14.52.
