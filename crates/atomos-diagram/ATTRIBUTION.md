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
(`cargo xtask __adopted`) fails the `deps` stage where an advisory names the
version followed, and a newer dagre release that changes a file named
below is a dated work item. The origin is declared in the manifest's
`[package.metadata.atomos.origin]`, the upstream files followed are hashed
in `ci/adopted/dagre.sha256` and its units listed in
`ci/adopted/dagre.units`, and stage 1's conformance rule C-ORIGIN-1 holds
the three equal.

### Provenance, and the source chosen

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

### Measured before the adoption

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
file of dagre says so in its `//!`, and what atomos changed in it
("Follows `dagre`: `<path>`; <what atomos changed>."), as the licence's
section 4(b) asks; what each follows is said under Files below.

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

## What atomos changed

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

## Changes taken

dagre is followed as its release 0.1.2 holds it; supramark's two rewrites
beyond dagre-rs's `v0.1.1` (above) are of that release, not changes taken
beside it.

None.

## Upstream tests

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

- `dagre:src/graph/tests.rs` -> `src/layered/graph.rs` -- the graph's own (nodes, edges, directed and undirected, multigraph, compound, `set_path`, `node_mut`, and their "additional" groups); those of `filter_nodes`, `sinks`, `is_leaf` and the default label factories not ported: the items are not kept
- `dagre:src/graph/tests.rs` -- not ported: its groups "Algorithm -- ..." (topological sort, `is_acyclic`, Tarjan, `find_cycles`, components, depth-first orders, Dijkstra, Prim) test `src/graph/alg.rs`, which is not taken; atomos-graph's own tests hold orders and cycles
- `dagre:src/layout/tests.rs` -> `src/layered/acyclic.rs` -- acyclic, greedy-fas-test.ts, acyclic-test.ts; the greedy heuristic's tests not ported, each acyclic test's property -- no cycle left, every edge turned back after -- held of atomos-graph's removal
- `dagre:src/layout/tests.rs` -> `src/layered/rank/`, `src/layered/nesting.rs` -- rank, nesting-graph-test.ts
- `dagre:src/layout/tests.rs` -> `src/layered/normalise.rs`, `src/layered/parent_dummy_chains.rs`, `src/layered/border_segments.rs`, `src/layered/coordinate_system.rs` -- normalize, normalize-test.ts, parent-dummy-chains-test.ts, add-border-segments-test.ts, coordinate system
- `dagre:src/layout/tests.rs` -> `src/layered/order/` -- order, cross count, order/*-test.ts
- `dagre:src/layout/tests.rs` -> `src/layered/position/` -- position
- `dagre:src/layout/tests.rs` -> `src/layered/util.rs` -- utility, util-test.ts
- `dagre:src/layout/tests.rs` -> `src/layered/pipeline.rs` -- full layout, layout-test.ts, edge-point dedupe; a test of an option no figure sets not ported (`## Not taken`)
- `dagre:src/layout/intersect.rs` -> `src/layered/intersect.rs` -- its tests; those of ellipses and polygons not ported, the shapes not kept
- `dagre:src/layout/rank/network_simplex.rs` -> `src/layered/rank/network_simplex.rs` -- its tests
- `dagre:src/layout/position/bk.rs` -> `src/layered/position/brandes_koepf.rs` -- its tests
- `dagre:tests/cross_validate.rs` -> `src/layered/mod.rs` -- in `tests::reference`, its reference data `cross-validate/reference_data.json` kept as the fixture `tests/fixtures/layered/dagre-js-reference.json`; each of the 30 reference layouts the oracle of its graph's, dagre.js's own output
- `dagre` documentation examples: 1 -- the example of `src/layout/intersect.rs`'s module documentation, a ray along the axis leaving a 100 by 60 rectangle at its side; its case held by `src/layered/intersect.rs`'s `a_wide_box_is_left_through_the_side_the_ray_meets`, its ellipse and polygon not taken

## Names

The files renamed are paired under `## Files`: in atomos's spelling
(`normalise`, `barycentre`) or named in words (`brandes_koepf` for `bk`,
`labels` for `types`). An item that names a thing otherwise than dagre
says dagre's name in its documentation: Brandes and Koepf's alignments,
which dagre keys in a map by `dl`, `dr`, `ul` and `ur`, are the variants
of `Alignment`. No item of dagre's is paired with one of atomos's here.

None.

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

- `dagre:src/graph/mod.rs` -> `src/layered/graph.rs` -- ordered maps (`BTreeMap`) beside the insertion orders in place of `HashMap`s, an edge keyed by a struct of its two ends and its name in place of a string joined by `\x01`, the graph's own label a third type parameter in place of a `Box<dyn Any>`, the names it makes counted by the graph (`fresh_name`), no `unwrap`, and what the layout does not call (`filter_nodes`, `sinks`, `is_leaf`, the default label factories) not taken: no hasher's seed reaches an order, no name a node may hold can break a key, the graph's label is typed, and nothing is kept that no figure calls
- `dagre:src/layout/acyclic.rs` -> `src/layered/acyclic.rs` -- dagre's depth-first and greedy searches for a feedback arc set replaced by `atomos-graph`'s order, which reports each cycle, an edge closing each turned round until there is an order, a turned edge named by the run's own count (`_rev<n>`) in place of the process's `unique_id`, and the undo unchanged but for names: orders and cycles are found in one place (decision 0159), and the same graph is broken the same way in every process
- `dagre:src/layout/add_border_segments.rs` -> `src/layered/border_segments.rs` -- onto the typed working graph (`LayoutGraph`), a side's node made as a dummy of the typed kind `Dummy::Border`, the two sides' lists reached by one helper (`side`), the rank's cast to an index said with its reason, and names in words: the graph's label and a dummy's kind are typed, not looked up or spelt at run time, and a cast says why it loses nothing
- `dagre:src/layout/coordinate_system.rs` -> `src/layered/coordinate_system.rs` -- onto the typed working graph, the direction read from its typed label in place of `graph_label::<GraphLabel>()`, and names in words: the graph's own label is typed, not looked up by its type at run time
- `dagre:src/layout/intersect.rs` -> `src/layered/intersect.rs` -- the rectangle alone (`intersect_rect`, its centre a `Point`), `intersect_ellipse` and `intersect_polygon` not taken: atomos draws every node as a rectangle
- `dagre:src/layout/mod.rs` -> `src/layered/pipeline.rs` -- the same steps in dagre's order onto the typed working graph and its typed label, the options no figure sets (the acyclicer, the ranker, one alignment alone, the rank alignment, `tie_keep_first`, a label left of its edge) not taken, the cycle removal `atomos-graph`'s, each dummy's kind typed (`Dummy`) in place of a string, and the longer steps cut into helpers named in words: orders and cycles are found in one place (decision 0159), nothing is kept that no figure sets, and the graph's label and a dummy's kind are typed
- `dagre:src/layout/nesting_graph.rs` -> `src/layered/nesting.rs` -- onto the typed working graph and its typed label, the root returned whole in place of an `Option`, the depths and the separation kept as `i32` in place of a `usize` cast at each use, the recursion's arguments gathered in one struct (`Nesting`), and each dummy's kind typed: no cast is left to lose a value, and the graph's label and a dummy's kind are typed
- `dagre:src/layout/normalize.rs` -> `src/layered/normalise.rs` -- onto the typed working graph, the edge handed on whole in place of its parts, the chain walked by a range of ranks, each dummy's kind typed (`Dummy::Edge`, `Dummy::EdgeLabel`), the undo setting the edge's label once at its end in place of twice, and the name in atomos's spelling (`normalise`): a dummy's kind is typed, not a string, and atomos's names are its spelling's
- `dagre:src/layout/order/add_subgraph_constraints.rs` -> `src/layered/order/subgraph_constraints.rs` -- onto the typed working graph, the previous child at each level taken by the map's `insert` and the top's `Option::replace` in place of a read before a write, and names in words: the same constraints with one lookup fewer, and atomos's names are words
- `dagre:src/layout/order/barycenter.rs` -> `src/layered/order/barycentre.rs` -- onto the typed working graph, a node's place made a float by one helper (`order_position`) whose cast says its reason, the weights widened by `f64::from`, and the names in atomos's spelling (`barycentre`): no conversion loses a value unsaid, and atomos's names are its spelling's
- `dagre:src/layout/order/build_layer_graph.rs` -> `src/layered/order/layer_graph.rs` -- onto the typed working graph, the root's name made from the graph's own node count in place of the process's `unique_id` and kept in the typed label's `root` in place of a `String` label, the rank's index checked (`usize::try_from`), and two `unwrap`s gone: the same layer graph is named the same whatever ran before, and no lookup can panic
- `dagre:src/layout/order/cross_count.rs` -> `src/layered/order/crossings.rs` -- onto the typed working graph, the pairs of ranks summed by iterators, the weight widened by `i64::from`, the count's cast said with its reason, and names in words: no conversion loses a value unsaid
- `dagre:src/layout/order/init_order.rs` -> `src/layered/order/initial_order.rs` -- onto the typed working graph, the nested depth-first search a function of the module (`walk`), and the rank's index checked (`usize::try_from`) in place of a cast: no cast can lose a value
- `dagre:src/layout/order/mod.rs` -> `src/layered/order/mod.rs` -- onto the typed working graph, `tie_keep_first` not taken -- a later order of as few crossings is kept, as dagre's default keeps it --, each rank's order set by `assign_order`, and names in words: no figure sets the option
- `dagre:src/layout/order/resolve_conflicts.rs` -> `src/layered/order/conflicts.rs` -- the barycentres compared by a match in place of `unwrap`s, the two entries' weighted sums by one loop, the weights widened by `f64::from`, and names in words (`take_in_order`): no lookup can panic and no conversion loses a value
- `dagre:src/layout/order/sort.rs` -> `src/layered/order/sort.rs` -- each entry's barycentre and weight taken with it when sorted in place of six `unwrap`s -- an entry with a barycentre but no weight kept in place --, the comparison by `partial_cmp`, the weights widened by `f64::from`, and the entries kept in place taken by `Vec::pop_if`: no lookup can panic and no conversion loses a value
- `dagre:src/layout/order/sort_subgraph.rs` -> `src/layered/order/sort_subgraph.rs` -- onto the typed working graph, the borders' predecessors' places by `order_position`, a result with no barycentre read as nought by `unwrap_or` in place of `unwrap`s, the weights widened by `f64::from`, and names in words: no lookup can panic and no conversion loses a value
- `dagre:src/layout/parent_dummy_chains.rs` -> `src/layered/parent_dummy_chains.rs` -- onto the typed working graph and its typed label, the path walked by `get` in place of an index past its end, a postorder number's containment one method (`Postorder::holds`), and names in words: no index can panic, and the graph's label is typed
- `dagre:src/layout/position/bk.rs` -> `src/layered/position/brandes_koepf.rs` -- the four alignments a type of their own (`Alignment`) in place of the map's keys `dl`, `dr`, `ul` and `ur`, in the same order, onto the typed working graph, the medians by integer halves in place of a float's floor and ceiling, the option of one alignment alone (`align`) and the log line not taken, and names in words (`separation`): the alignments' order is the type's, nothing is kept that no figure sets, and a pure layout logs nothing
- `dagre:src/layout/position/mod.rs` -> `src/layered/position/mod.rs` -- onto the typed working graph and its typed label, the rank alignment (`rank_align`) not taken -- every node centred in its rank, dagre's default --, and the tallest node of a rank found once: no figure sets the option
- `dagre:src/layout/rank/feasible_tree.rs` -> `src/layered/rank/feasible_tree.rs` -- onto the typed working graph, the spanning tree's type named (`SpanningTree`), the nested search a function of the module (`grow`), the edge of least slack by `min_by_key`, the first such edge as before, and the loop ended by `while let`: the same tree, in atomos's form of a loop and a search
- `dagre:src/layout/rank/mod.rs` -> `src/layered/rank/mod.rs` -- the network simplex alone onto the typed working graph, the tight-tree and longest-path rankers (`Ranker`) not taken: no figure sets another ranker
- `dagre:src/layout/rank/network_simplex.rs` -> `src/layered/rank/network_simplex.rs` -- onto the typed working graph, its twelve `unwrap`s gone -- an entering edge an `Option` that ends the loop, a missing weight read as nought --, the cut values set in one pass over the postorder's children, and names in words: no lookup can panic
- `dagre:src/layout/rank/util.rs` -> `src/layered/rank/util.rs` -- onto the typed working graph, the nested search a function of the module (`place`), the slack by zipping the two ranks, and an edge's label by `edge_by_obj`: the same ranks, with no lookup repeated
- `dagre:src/layout/types.rs` -> `src/layered/labels.rs` -- crate-visible in place of public, the graph's label typed in the graph (`LayoutGraph`), a dummy's kind an enum (`Dummy`) in place of a string, the options no figure sets (`Align`, `Acyclicer`, `Ranker`, `RankAlign`, `tie_keep_first`, a label left of its edge) and the node fields no step reads (`e`, `label`, `class`, the paddings, `rx`, `ry`, `shape`, `extra`) not taken, the self-loop's fields named `loop_edge` and `loop_label`, and `Centre` in atomos's spelling: nothing is kept that no figure sets or no step reads, and a label's kinds are typed
- `dagre:src/layout/util.rs` -> `src/layered/util.rs` -- onto the typed working graph, a dummy named by the graph's own count (`fresh_name`) in place of the process's `unique_id` and its kind typed (`Dummy`), `intersect_node` the rectangle alone (the diamond's and the ellipse's outlines not taken), the empty ranks found in an ordered map of ranks in place of an indexed vector, the rank factor's cast said with its reason, and the test-only `successor_weights` and `predecessor_weights` not taken: a layout's dummies are named the same whatever ran before, atomos draws every node as a rectangle, and nothing in the layout calls the weight maps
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
