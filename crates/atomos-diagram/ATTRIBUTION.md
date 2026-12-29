# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| dagre | crates.io | 0.1.2 | 0.1.2 | Apache-2.0 |

This crate, atomos's one diagram engine, is atomos's own code but for its
layered layout, the module `src/layered/`, which is adopted code: **dagre**
0.1.2 (crates.io's `dagre-0.1.2.crate`, SHA-256
`7a166e8da25772821025c6c965c8a43825ccdce2b60ab0386fa876ae884f0806`, the
checksum crates.io's index records), "a Rust port of dagre -- directed
graph layout using the Sugiyama method", taken in on 2026-12-29 (block
diagramengine3, roadmap M14.52 part 3; decision 0314 section 7 and
decision 0439). dagre is itself a port: it follows the JavaScript library
**dagre.js** (`@dagrejs/dagre` 3.0.1-pre, commit
`4713b59bfa05af56cf58aa01e2027adf5d2dcf88`, MIT) and the graph library
graphlib it is built on -- network-simplex ranking (Gansner et al.,
1993), crossing reduction by barycentres, Brandes and Koepf's coordinates
(2001), compound graphs and edge labels. dagre is named here as the origin
only; the code is atomos's own, held to atomos's whole standard, and
compatible with nothing upstream. Upstream is watched: the CI driver
(`cargo xtask adopted`) fails the `deps` stage where an advisory names the
version followed, and a newer dagre release that changes a file named
below is a dated work item. The origin is declared in the manifest's
`[package.metadata.atomos.origin]`, the upstream files followed are hashed
in `ci/adopted/dagre.sha256` and its units listed in
`ci/adopted/dagre.units`, and stage 1's conformance rule C-ORIGIN-1 holds
the three equal.

## Provenance, and the source chosen

dagre's publisher changed between its releases, so both sources were read
before a line was taken (2026-12-29):

- **kookyleo/dagre-rs** on GitHub, archived (read-only) on 2026-07-28: 25
  commits from 2026-04-10 to 2026-07-28 by one author, kookyleo, the port
  built step by step against dagre.js's own tests and its cross-validation
  on reference layouts; its tag `v0.1.1` is commit
  `ad891113d80f5d0305962a0e45e88715e15873f4`, which crates.io's 0.1.1
  (SHA-256 `9468ae6a4b98e7102e0e59ba8f9aacd2266cec71817c19b62b2d61ee260524c1`)
  names in its `.cargo_vcs_info.json`.
- **Actrium/supramark**'s `crates/dagre`, from which 0.1.2 was published
  by another account (its `.cargo_vcs_info.json` names supramark's commit
  `c3cf19f7248d7f0cc6c2d4e72c4364199ff5664d`): a Git subtree merge of
  `ad891113` on 2026-05-09 that keeps dagre-rs's history, and six commits
  since -- two of metadata (repository addresses), one bootstrap of
  supramark's workspace, one that adds `UPSTREAM.md`, one that applies two
  mechanical rewrites clippy asked for (`7133258443e2`: an
  `and_then` written `filter` in `src/graph/mod.rs`'s `filter_nodes`, a
  `sort_by` written `sort_by_key` with `Reverse` in
  `src/layout/order/sort.rs`) and the version's bump.

The code of 0.1.2 is therefore dagre-rs's `v0.1.1`, line for line, but for
those two rewrites, each of the same meaning; every line's history is
followed in dagre-rs's repository, and the two rewrites in supramark's.
The crate follows the **crates.io release 0.1.2**: the release the
decision names, the newest, a file whose checksum a lock and the advisory
databases name, and with the history of each line known.

What was measured before the adoption (2026-12-29, on a build VM, the
release as published): no `unsafe` in it; its 538 unit tests, its
cross-validation and its one documentation test pass; and 3,000 graphs
generated from a seed -- cycles, loops, many edges between two nodes,
edge labels, a cluster, each of the four directions -- laid out twice in
one process, in three processes and after other layouts had run, give
the same coordinates to the bit, and the same under every renaming of the
nodes, whether it keeps their names' order or reverses it. Its default
feature `json` cannot be switched off: with `default-features = false` the
release does not build, `src/graph/json.rs` naming serde unconditionally.

## Licence

dagre is licensed Apache-2.0 (its `LICENSE`, the Apache License 2.0 whole,
its appendix's copyright line not filled in; its manifest names kookyleo
as its author). atomos's licence is Apache-2.0 too (the text is in
`LICENSES/Apache-2.0.txt`). Each file of `src/layered/` that follows a
file of dagre says so in its `//!`, and that atomos changed it ("Adopted,
and changed by atomos, from dagre's ..."), as the licence's section 4(b)
asks; how is said under Files below.

dagre is a port of dagre.js, licensed MIT, whose notice must travel with
every copy and substantial portion -- of a port as of the original, which
dagre's README does not carry. It is this, word for word as dagre.js's
`LICENSE` writes it (read from the copy of it at dagre.js v2.0.2, commit
`ba986662394f8f3ed608717194e5958f3386ce01`, which the crate dugong 0.12.5
carries in `THIRD_PARTY_LICENSES/dagre/LICENSE`, SHA-256
`6a349742a6cb219d5a2fc8d0844f6d89a6efc62e20c664450d884fc7ff2d6015`):

    Copyright (c) 2012-2014 Chris Pettitt

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in
    all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    THE SOFTWARE.

graphlib, which dagre.js builds on and dagre ports in `src/graph/`, is by
the same author under the same terms.

## What was changed, and what is atomos's own

- **The same layout for the same figure, by construction.** dagre walks
  its graph in insertion order, kept beside maps keyed by a hash of a
  random seed per process; the working graph's maps are ordered maps here,
  so that no seed reaches an order, and an edge's key is its two ends and
  its name, not one string joined by a control character a name could
  hold. dagre named its dummy nodes from one counter of the process, so
  that a layout's names depended on how many layouts ran before it; each
  graph counts the names it makes here.
- **Cycles are found in one place.** dagre's own removal of cycles -- a
  search by depth or dagre.js's greedy heuristic for a feedback arc set --
  is not taken: `atomos-graph`'s `Graph::order`, the one place atomos finds
  orders and cycles (decision 0159), reports each cycle, the edge that
  closes it is turned round, and the order is asked again until there is
  one; the edges turned round are turned back after the layout as dagre
  turned back its own.
- **Typed.** The graph's own label is the graph's third type parameter,
  not a value looked up by its type at run time.
- **Trimmed to what atomos's figures use** (CONTRIBUTING section 5d rule
  47): graphlib's algorithms, its JSON form and the options no figure
  sets are left out (below).
- **No logging.** dagre logged one line by `log`; a pure layout says
  nothing, and atomos-diagram depends on no logger.
- **The interface is atomos's.** A figure is laid out from the drawing
  model's nodes and edges, measured in the faces the page embeds, and
  becomes a `Drawing` the geometric check judges (`src/layered/mod.rs`,
  atomos's own).

## Tests

dagre 0.1.2 carries 538 unit tests -- `src/graph/tests.rs` (265),
`src/layout/tests.rs` (183), and the inline tests of
`src/layout/intersect.rs` (8), `src/layout/rank/network_simplex.rs` (34)
and `src/layout/position/bk.rs` (48) -- most of them dagre.js's and
graphlib's own tests ported, and `tests/cross_validate.rs`, which lays out
30 graphs and compares each node's place, rank and order and each edge's
points with the layouts dagre.js 3.0.1-pre made of them
(`cross-validate/reference_data.json`). Each test of the interface atomos
keeps is ported to atomos's harness and named as section 5d names tests,
in the tests of the module that follows the file it tests:

| Upstream tests | atomos's tests | |
| --- | --- | --- |
| `src/graph/tests.rs`, the graph's own (nodes, edges, directed and undirected, multigraph, compound, `set_path`, `node_mut`, and their "additional" groups) | `src/layered/graph.rs` | those of `filter_nodes`, `sinks`, `is_leaf` and the default label factories not ported: the items are not kept |
| `src/graph/tests.rs`, "Algorithm -- ..." (topological sort, `is_acyclic`, Tarjan, `find_cycles`, components, depth-first orders, Dijkstra, Prim) | none | `src/graph/alg.rs` is not taken; atomos-graph's own tests hold orders and cycles |
| `src/layout/tests.rs`, acyclic, greedy-fas-test.ts, acyclic-test.ts | `src/layered/acyclic.rs` | the greedy heuristic's tests not ported; each acyclic test's property -- no cycle left, every edge turned back after -- held of atomos-graph's removal |
| `src/layout/tests.rs`, rank, nesting-graph-test.ts | `src/layered/rank/`, `src/layered/nesting.rs` | |
| `src/layout/tests.rs`, normalize, normalize-test.ts, parent-dummy-chains-test.ts, add-border-segments-test.ts, coordinate system | `src/layered/normalise.rs`, `src/layered/parent_dummy_chains.rs`, `src/layered/border_segments.rs`, `src/layered/coordinate_system.rs` | |
| `src/layout/tests.rs`, order, cross count, order/*-test.ts | `src/layered/order/` | |
| `src/layout/tests.rs`, position | `src/layered/position/` | |
| `src/layout/tests.rs`, utility, util-test.ts | `src/layered/util.rs` | |
| `src/layout/tests.rs`, full layout, layout-test.ts, edge-point dedupe | `src/layered/pipeline.rs` | a test of an option no figure sets not ported (below) |
| `src/layout/intersect.rs` tests | `src/layered/intersect.rs` | those of ellipses and polygons not ported where the shapes are not kept |
| `src/layout/rank/network_simplex.rs` tests | `src/layered/rank/network_simplex.rs` | |
| `src/layout/position/bk.rs` tests | `src/layered/position/brandes_koepf.rs` | |
| `tests/cross_validate.rs` and `cross-validate/reference_data.json` | `src/layered/mod.rs` (`tests::reference`), the reference data kept as the fixture `tests/fixtures/layered/dagre-js-reference.json` | each of the 30 reference layouts the oracle of its graph's: dagre.js's own output |

dagre 0.1.2's one documentation test, the example of its root
`src/lib.rs`, is not ported: the root and its interface are not taken
(below), and the module's own example in `src/layered/mod.rs` runs in
its place.

## Not taken

- `dagre:src/lib.rs` -- the crate's root and its re-exports; the module's interface is atomos's own
- `dagre:src/util.rs` -- the process-wide counter of names, replaced by each graph's own count

Inside the units followed, these are left out as well: `src/graph/alg.rs`
(graphlib's algorithms -- topological sort, cycles, components, shortest
paths, spanning trees -- which the layout calls none of; orders and cycles
are `atomos-graph`'s, decision 0159) and `src/graph/json.rs` (the graph
written as JSON through serde: the layout reads and writes no JSON, and
`atomos-json` is atomos's one JSON); `src/layout/acyclic.rs`'s searches for
a feedback arc set (above); `src/layout/intersect.rs`'s outlines of an
ellipse and a polygon (atomos draws every node as a rectangle); the
options no figure of atomos sets -- the rankers other than the network
simplex, one of Brandes and Koepf's alignments taken alone, a node set
to the top or bottom of its rank, a label left of its edge; and,
outside `src/`, `cross-validate/generate_reference.mjs` and `SETUP.md` (a
Node.js program that made the reference data, which is kept), `README.md`,
`UPSTREAM.md` and `.github/`.

## Files

- `dagre:src/graph/mod.rs` -> `src/layered/graph.rs` -- graphlib's graph: ordered maps, an edge keyed by its ends and name, the graph's label typed, the graph's own count of the names it makes; trimmed to what the layout calls
- `dagre:src/layout/acyclic.rs` -> `src/layered/acyclic.rs` -- the edges turned back after the layout; the cycles found by atomos-graph, its search for a feedback arc set not taken
- `dagre:src/layout/add_border_segments.rs` -> `src/layered/border_segments.rs` -- a cluster's border nodes on each rank it spans
- `dagre:src/layout/coordinate_system.rs` -> `src/layered/coordinate_system.rs` -- the layout's axes turned for its direction and back
- `dagre:src/layout/intersect.rs` -> `src/layered/intersect.rs` -- where an edge meets a node's rectangle
- `dagre:src/layout/mod.rs` -> `src/layered/pipeline.rs` -- the layout's steps in order, and the steps of its own
- `dagre:src/layout/nesting_graph.rs` -> `src/layered/nesting.rs` -- the nesting graph that keeps a cluster's members within its ranks
- `dagre:src/layout/normalize.rs` -> `src/layered/normalise.rs` -- a long edge cut into one dummy a rank, and joined again
- `dagre:src/layout/order/add_subgraph_constraints.rs` -> `src/layered/order/subgraph_constraints.rs` -- clusters kept apart in a rank's order
- `dagre:src/layout/order/barycenter.rs` -> `src/layered/order/barycentre.rs` -- a node's barycentre among its neighbours in the rank before
- `dagre:src/layout/order/build_layer_graph.rs` -> `src/layered/order/layer_graph.rs` -- the graph of one rank and the edges into it
- `dagre:src/layout/order/cross_count.rs` -> `src/layered/order/crossings.rs` -- the crossings between two ranks, counted by an accumulator tree
- `dagre:src/layout/order/init_order.rs` -> `src/layered/order/initial_order.rs` -- the first order, by a search by depth
- `dagre:src/layout/order/mod.rs` -> `src/layered/order/mod.rs` -- the sweeps down and up, the best order kept
- `dagre:src/layout/order/resolve_conflicts.rs` -> `src/layered/order/conflicts.rs` -- the constraints of clusters merged into the barycentres
- `dagre:src/layout/order/sort.rs` -> `src/layered/order/sort.rs` -- a rank's entries sorted by barycentre, those without one kept in place
- `dagre:src/layout/order/sort_subgraph.rs` -> `src/layered/order/sort_subgraph.rs` -- a cluster's members sorted, the cluster as one entry of its parent
- `dagre:src/layout/parent_dummy_chains.rs` -> `src/layered/parent_dummy_chains.rs` -- each dummy of a long edge given the cluster it passes through
- `dagre:src/layout/position/bk.rs` -> `src/layered/position/brandes_koepf.rs` -- Brandes and Koepf's four alignments, compacted and balanced
- `dagre:src/layout/position/mod.rs` -> `src/layered/position/mod.rs` -- each rank's height and place across, each node's place along it
- `dagre:src/layout/rank/feasible_tree.rs` -> `src/layered/rank/feasible_tree.rs` -- a tight spanning tree the network simplex starts from
- `dagre:src/layout/rank/mod.rs` -> `src/layered/rank/mod.rs` -- the ranks, by the network simplex
- `dagre:src/layout/rank/network_simplex.rs` -> `src/layered/rank/network_simplex.rs` -- Gansner et al.'s network simplex: cut values, the entering and leaving edges
- `dagre:src/layout/rank/util.rs` -> `src/layered/rank/util.rs` -- the ranks by the longest path, an edge's slack
- `dagre:src/layout/types.rs` -> `src/layered/labels.rs` -- what the layout keeps of a node, an edge and the graph; trimmed to the options atomos's figures set
- `dagre:src/layout/util.rs` -> `src/layered/util.rs` -- dummies, the graph without clusters, the ranks made to start at zero and their empty ones removed, the matrix of ranks
- own -> `src/bus/figure.rs` -- the network plan's whole figure: the sites' clusters in rows, the Internet above, the lines between them
- own -> `src/bus/mod.rs` -- the network plan's bus layout
- own -> `src/bus/order.rs` -- the order of a site's buses, the one that costs the drawing least
- own -> `src/bus/plan.rs` -- the plan a network figure is drawn from, and the boxes of its machines
- own -> `src/bus/site.rs` -- one site's cluster: its routers as bars, its networks as buses, its machines on stubs
- own -> `src/check.rs` -- the geometric check every drawing passes before it is written
- own -> `src/drawing.rs` -- the drawing model
- own -> `src/geometry.rs` -- the grid of a tenth of a pixel
- own -> `src/layered/mod.rs` -- atomos's interface: a layered figure of the drawing model's nodes and edges laid out into a drawing
- own -> `src/lib.rs` -- the crate's description and its modules
- own -> `src/style.rs` -- the house style sheet
- own -> `src/svg.rs` -- the SVG writer
- own -> `src/text.rs` -- every text measured from the face the page embeds
