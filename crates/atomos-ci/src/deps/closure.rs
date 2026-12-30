// SPDX-License-Identifier: Apache-2.0

//! cargo's resolved graph on the one engine of graphs, `atomos-graph`
//! (decision 0159; decision 0200, amended 2026-12-29: a leaf the driver
//! reaches): what a crate's test build is built from, as cargo builds it
//! (roadmap M0.641; REQ-CI-6194, REQ-CI-6195), what its own library and
//! programs are ([`built`]), and the members two resolved graphs differ for
//! ([`differing`]). No walk of cargo's edges is written in the driver: each
//! is [`atomos_graph::Graph::closure`] over the relations an edge is read
//! as. Every reader of the driver that asks what a crate's build is built
//! from, or whose build a package reaches, asks it here: the affected
//! selection ([`crate::affected`]), the judging of a red against its base
//! ([`crate::verdict::base::beneath`]), what only a test may build in
//! ([`crate::deps::development`]), and the read set and the verdicts' keys
//! that follow them.
//!
//! **The relations.** An edge cargo declares under a normal section or a
//! build script's is [`BUILT_IN`] -- the crate does not build without it,
//! `Requires(Hard)` -- and one declared under development alone is
//! [`DEVELOPMENT`] -- the crate builds without it, its tests, examples and
//! benchmarks do not, `Requires(Soft)`. An edge declared under both is
//! both.
//!
//! **The rule** ([`of`]). A crate's test build links every package it
//! depends on, by either relation, and every package those build into
//! themselves, followed down through [`BUILT_IN`] alone: cargo builds a
//! dependency's library, never its tests. Its reverse, the crates whose
//! build a change reaches ([`reaching`]), is the same rule read from the
//! other end: every crate built from a changed one through [`BUILT_IN`],
//! followed up, and the crates whose tests depend on one of those, one
//! step.
//!
//! **Two graphs compared** ([`differing`]). A change to the lock or to the
//! workspace's manifest reaches a member where what its test build is built
//! from differs: a package of its closure, or the member itself, whose
//! entry as `cargo metadata` says it -- version and source, features,
//! declarations, edges -- is in one graph and not in the other
//! ([`crate::deps::metadata::Whole`]). A member whose closure, sources and
//! features are the same in both builds the same bytes. Only the member's
//! own entry is compared whole: every other package of its closure is built
//! into it as a library, so its development dependencies -- declarations
//! and edges -- are left out of its entry, and a development dependency
//! that moves reaches the crates whose tests link it, never their
//! dependants.
//!
//! What a program links into its own bytes -- its normal edges alone, never
//! a build script's or a procedural macro, which run in the compiler -- is
//! another relation, read where it is asked: a program's licences
//! ([`crate::deps::licences`]), and the packages beyond the workspace that
//! reach a C library, the bindings a sanitizer's build cannot instrument
//! ([`crate::sanitizers::selection`]).

use std::collections::{BTreeMap, BTreeSet};

use atomos_graph::{Direction, Node, Relation, Strength};

use crate::deps::metadata::{Metadata, Whole};

/// An edge built into what depends: a normal dependency, or its build
/// script's.
pub const BUILT_IN: Relation = Relation::Requires(Strength::Hard);

/// An edge its tests, examples and benchmarks alone link: a development
/// dependency.
pub const DEVELOPMENT: Relation = Relation::Requires(Strength::Soft);

/// A graph of packages, each by its name or its ID, an edge from each to
/// what it depends on, [`BUILT_IN`] or [`DEVELOPMENT`].
pub type Graph = atomos_graph::Graph<String>;

/// The relation of an edge, [`BUILT_IN`] where `built_in` says so.
#[must_use]
pub fn relation(built_in: bool) -> Relation {
    if built_in { BUILT_IN } else { DEVELOPMENT }
}

/// The relation of an edge declared as both `held` and `other`: built in
/// where either is.
#[must_use]
pub fn joined(held: Relation, other: Relation) -> Relation {
    relation(held == BUILT_IN || other == BUILT_IN)
}

/// The graph of `nodes` and `edges`, each `(from, relation, to)`.
#[must_use]
pub fn made(
    nodes: impl IntoIterator<Item = String>,
    edges: impl IntoIterator<Item = (String, Relation, String)>,
) -> Graph {
    Graph::of_edges(
        nodes,
        edges
            .into_iter()
            .map(|(from, relation, to)| (from, relation, to, "")),
    )
}

/// The graph of `metadata`, by Cargo's IDs: each node's edges, built in
/// where Cargo declares an edge under a normal or a build section
/// ([`crate::deps::metadata::Edge::is_built_in`]).
#[must_use]
pub fn graph(metadata: &Metadata) -> Graph {
    let nodes = &metadata.resolve.nodes;
    made(
        nodes.iter().map(|node| node.id.clone()),
        nodes.iter().flat_map(|node| {
            node.deps.iter().map(|edge| {
                (
                    node.id.clone(),
                    relation(edge.is_built_in()),
                    edge.pkg.clone(),
                )
            })
        }),
    )
}

/// The packages `nodes` of `graph` are, by name or ID.
fn named(graph: &Graph, nodes: impl IntoIterator<Item = Node>) -> BTreeSet<String> {
    nodes.into_iter().map(|node| graph[node].clone()).collect()
}

/// `first`, packages of `graph`, and every package they build in, followed
/// down through [`BUILT_IN`] alone.
fn built_from(graph: &Graph, first: &[Node]) -> BTreeSet<String> {
    named(
        graph,
        graph.closure(first, Direction::Dependencies, |relation| {
            relation == BUILT_IN
        }),
    )
}

/// What the test build of `start` in `graph` is built from: every package
/// it depends on, by either relation, and every package those build into
/// themselves, followed down; `start` itself not among them, even where a
/// development edge leads back to it.
#[must_use]
pub fn of(graph: &Graph, start: &str) -> BTreeSet<String> {
    let first: Vec<Node> = graph
        .node(&start.to_owned())
        .into_iter()
        .flat_map(|node| graph.dependencies(node))
        .filter_map(|step| graph.node(step.to))
        .collect();
    let mut reached = built_from(graph, &first);
    reached.remove(start);
    reached
}

/// What the build of `start`'s own library and programs is built from --
/// what it ships: every package it builds in, followed down through
/// [`BUILT_IN`] alone; `start` among them only where such an edge leads
/// back to it.
#[must_use]
pub fn built(graph: &Graph, start: &str) -> BTreeSet<String> {
    let first: Vec<Node> = graph
        .node(&start.to_owned())
        .into_iter()
        .flat_map(|node| graph.dependencies(node))
        .filter(|step| step.relation == BUILT_IN)
        .filter_map(|step| graph.node(step.to))
        .collect();
    built_from(graph, &first)
}

/// Every package of `graph` whose test build is built from one of `seeds`
/// ([`of`]), each with the seeds it is built from; a seed is among them
/// only where it is built from another. Those are what the seeds' built-in
/// dependants are, followed up, and the packages one edge of either
/// relation above them.
#[must_use]
pub fn reaching(graph: &Graph, seeds: &BTreeSet<String>) -> BTreeMap<String, BTreeSet<String>> {
    let starts: Vec<Node> = seeds.iter().filter_map(|seed| graph.node(seed)).collect();
    let above = graph.closure(&starts, Direction::Dependents, |relation| {
        relation == BUILT_IN
    });
    let near: BTreeSet<Node> = above
        .iter()
        .flat_map(|node| graph.dependents(*node))
        .filter_map(|step| graph.node(step.from))
        .chain(above.iter().copied())
        .collect();
    near.into_iter()
        .filter_map(|node| {
            let package = &graph[node];
            let held: BTreeSet<String> = of(graph, package).intersection(seeds).cloned().collect();
            (!held.is_empty()).then(|| (package.clone(), held))
        })
        .collect()
}

/// The members of the workspace of `base` and `tree`, two graphs of it,
/// whose test build is built from what differs between them: each by its
/// name, with the packages that differ -- `-<name> <version>` where the
/// base's entry is not the tree's, `+<name> <version>` where the tree's is
/// not the base's, the member itself among them. A member of one graph
/// alone differs by every package of its closure.
#[must_use]
pub fn differing(base: &Whole, tree: &Whole) -> BTreeMap<String, BTreeSet<String>> {
    let (base_closures, tree_closures) = (closures(base), closures(tree));
    let names: BTreeSet<&str> = base_closures
        .keys()
        .chain(tree_closures.keys())
        .copied()
        .collect();
    let empty = BTreeMap::new();
    names
        .into_iter()
        .filter_map(|name| {
            let base_entries = base_closures.get(name).unwrap_or(&empty);
            let tree_entries = tree_closures.get(name).unwrap_or(&empty);
            let packages: BTreeSet<String> = base_entries
                .iter()
                .filter(|(entry, _)| !tree_entries.contains_key(*entry))
                .map(|(_, package)| format!("-{package}"))
                .chain(
                    tree_entries
                        .iter()
                        .filter(|(entry, _)| !base_entries.contains_key(*entry))
                        .map(|(_, package)| format!("+{package}")),
                )
                .collect();
            (!packages.is_empty()).then(|| (name.to_owned(), packages))
        })
        .collect()
}

/// Each member of `whole` by its name, with the entries of its closure and
/// itself ([`of`]), each with the package it is said as, `<name>
/// <version>`: the member's own entry whole, every other's as a build of
/// another reads it ([`crate::deps::metadata::Entry`]).
fn closures(whole: &Whole) -> BTreeMap<&str, BTreeMap<&str, String>> {
    let graph = graph(&whole.metadata);
    let packages: BTreeMap<&str, &crate::deps::metadata::Package> = whole
        .metadata
        .packages
        .iter()
        .map(|package| (package.id.as_str(), package))
        .collect();
    let said = |id: &str| {
        packages
            .get(id)
            .map(|package| format!("{} {}", package.name, package.version))
    };
    whole
        .metadata
        .workspace_members
        .iter()
        .filter_map(|member| {
            let name = packages.get(member.as_str())?.name.as_str();
            let own = whole.entries.get(member)?;
            // The member's tests are built from its entry whole; every other
            // package is built into them as a library, its development
            // dependencies left out.
            let mut entries: BTreeMap<&str, String> = of(&graph, member)
                .iter()
                .filter_map(|id| Some((whole.entries.get(id)?.built.as_str(), said(id)?)))
                .collect();
            entries.insert(own.tested.as_str(), said(member)?);
            Some((name, entries))
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_graph::Relation;
    use proptest::prelude::*;

    use super::{BUILT_IN, DEVELOPMENT, Graph, built, differing, graph, made, of, reaching};
    use crate::deps::metadata::read_whole;

    /// A graph of `edges`, each `(from, to, relation)`, every package named
    /// among them a node.
    fn drawn(edges: &[(&str, &str, Relation)]) -> Graph {
        made(
            Vec::new(),
            edges
                .iter()
                .map(|(from, to, relation)| ((*from).to_owned(), *relation, (*to).to_owned())),
        )
    }

    /// The names given, as a set.
    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// Verifies: REQ-CI-6194. Technique: equivalence partitioning over an
    /// edge's kind and its place -- a normal edge followed down, a
    /// development edge from the crate built, one from a crate it depends
    /// on, an edge of both kinds, a development edge back to the crate
    /// itself. Oracle: cargo's build model (The Cargo Book, "Specifying
    /// dependencies", development dependencies: "not used when compiling a
    /// package for building, but are used for compiling tests, examples,
    /// and benchmarks", and they "are not propagated to other packages
    /// which depend on this package").
    #[test]
    fn a_crate_s_tests_are_built_from_its_edges_and_their_built_in_closure() {
        let graph = drawn(&[
            ("app", "lib", BUILT_IN),
            ("app", "kit", DEVELOPMENT),
            ("lib", "core", BUILT_IN),
            ("lib", "checker", DEVELOPMENT),
            ("kit", "app", BUILT_IN),
            ("kit", "core", BUILT_IN),
            ("checker", "deep", BUILT_IN),
        ]);
        assert_eq!(of(&graph, "app"), set(&["core", "kit", "lib"]));
        assert_eq!(of(&graph, "lib"), set(&["checker", "core", "deep"]));
        assert_eq!(of(&graph, "kit"), set(&["app", "core", "lib"]));
        assert_eq!(of(&graph, "nowhere"), BTreeSet::new());
        // What each ships: built-in edges alone, from the start too.
        assert_eq!(built(&graph, "app"), set(&["core", "lib"]));
        assert_eq!(built(&graph, "kit"), set(&["app", "core", "lib"]));
        assert_eq!(built(&graph, "checker"), set(&["deep"]));
        // A package depended on twice -- under two names, of two kinds --
        // is one edge, built in where either is.
        let twice = read_whole(
            said_graph(
                "/r",
                &[("x", "0.1.0", true, ""), ("y", "0.1.0", true, "")],
                &[("x", "y", DEVELOPMENT), ("x", "y", BUILT_IN)],
            )
            .as_bytes(),
        )
        .expect("read");
        assert_eq!(
            built(
                &super::graph(&twice.metadata),
                "path+file:///r/crates/x#0.1.0"
            ),
            set(&["path+file:///r/crates/y#0.1.0"])
        );
        assert_eq!(built(&graph, "nowhere"), BTreeSet::new());
        assert_eq!(super::relation(false), DEVELOPMENT);
        // Who is built from `checker`: `lib`'s tests alone, never `app`'s.
        assert_eq!(
            reaching(&graph, &set(&["checker"])),
            BTreeMap::from([("lib".to_owned(), set(&["checker"]))])
        );
        // Who is built from `core`: everything that builds it in, and the
        // crates whose tests do.
        assert_eq!(
            reaching(&graph, &set(&["core", "lib"])),
            BTreeMap::from([
                ("app".to_owned(), set(&["core", "lib"])),
                ("kit".to_owned(), set(&["core", "lib"])),
                ("lib".to_owned(), set(&["core"])),
            ])
        );
    }

    /// The answer of `cargo metadata` for a workspace at `root`: each of
    /// `packages` -- its name, its version, whether it is a member (a path
    /// beneath `<root>/crates/`, else the registry's), the features Cargo
    /// turned on for it, comma-separated and quoted -- and `edges` between
    /// them by name, each of a kind.
    pub(crate) fn said_graph(
        root: &str,
        packages: &[(&str, &str, bool, &str)],
        edges: &[(&str, &str, Relation)],
    ) -> String {
        let registry = "registry+https://github.com/rust-lang/crates.io-index";
        let id = |name: &str| {
            packages
                .iter()
                .find(|(named, ..)| *named == name)
                .map_or_else(String::new, |(name, version, member, _)| {
                    if *member {
                        format!("path+file://{root}/crates/{name}#{version}")
                    } else {
                        format!("{registry}#{name}@{version}")
                    }
                })
        };
        let kind = |relation: &Relation| {
            if *relation == BUILT_IN {
                "null"
            } else {
                "\"dev\""
            }
        };
        let entries: Vec<String> = packages
            .iter()
            .map(|(name, version, member, _)| {
                let declared: Vec<String> = edges
                    .iter()
                    .filter(|(from, ..)| from == name)
                    .map(|(_, to, edge)| format!("{{\"name\":\"{to}\",\"kind\":{}}}", kind(edge)))
                    .collect();
                let (source, manifest) = if *member {
                    (
                        "null".to_owned(),
                        format!("{root}/crates/{name}/Cargo.toml"),
                    )
                } else {
                    (
                        format!("\"{registry}\""),
                        format!("/registry/{name}-{version}/Cargo.toml"),
                    )
                };
                format!(
                    "{{\"id\":\"{}\",\"name\":\"{name}\",\"version\":\"{version}\",\
                     \"source\":{source},\"manifest_path\":\"{manifest}\",\
                     \"dependencies\":[{}]}}",
                    id(name),
                    declared.join(",")
                )
            })
            .collect();
        let nodes: Vec<String> = packages
            .iter()
            .map(|(name, _, _, features)| {
                let from: Vec<&(&str, &str, Relation)> =
                    edges.iter().filter(|(from, ..)| from == name).collect();
                let deps: Vec<String> = from
                    .iter()
                    .map(|(_, to, edge)| {
                        format!(
                            "{{\"pkg\":\"{}\",\"name\":\"{to}\",\"dep_kinds\":[{{\"kind\":{}}}]}}",
                            id(to),
                            kind(edge)
                        )
                    })
                    .collect();
                let named: Vec<String> = from
                    .iter()
                    .map(|(_, to, _)| format!("\"{}\"", id(to)))
                    .collect();
                format!(
                    "{{\"id\":\"{}\",\"deps\":[{}],\"dependencies\":[{}],\"features\":[{features}]}}",
                    id(name),
                    deps.join(","),
                    named.join(",")
                )
            })
            .collect();
        let members: Vec<String> = packages
            .iter()
            .filter(|(_, _, member, _)| *member)
            .map(|(name, ..)| format!("\"{}\"", id(name)))
            .collect();
        format!(
            "{{\"packages\":[{}],\"workspace_members\":[{}],\"workspace_root\":\"{root}\",\
             \"resolve\":{{\"nodes\":[{}]}}}}",
            entries.join(","),
            members.join(","),
            nodes.join(",")
        )
    }

    /// Verifies: REQ-CI-6195. Technique: equivalence partitioning over two
    /// graphs of one workspace -- the same read from two directories, a
    /// package's version moved, a package's features changed, a member's
    /// development dependency moved, a member added. Oracle: cargo's build
    /// model: a member whose closure's entries are the same builds the
    /// same bytes and differs in nothing; one whose closure holds an entry
    /// of one graph alone differs by it, the base's `-`, the tree's `+`;
    /// a development dependency is linked into its own crate's tests
    /// alone (The Cargo Book, "Development dependencies": they "are not
    /// propagated to other packages which depend on this package").
    #[test]
    fn two_graphs_differ_for_the_members_whose_closure_holds_what_differs() {
        // Each graph: serde at `version` with `features`, proptest at
        // `checker`, the members named.
        let read =
            |root: &str, (version, features, checker): (&str, &str, &str), members: &[&str]| {
                let packages: Vec<(&str, &str, bool, &str)> = [
                    ("a", "0.1.0", true, ""),
                    ("b", "0.1.0", true, ""),
                    ("t", "0.1.0", true, ""),
                    ("serde", version, false, features),
                    ("proptest", checker, false, ""),
                ]
                .into_iter()
                .filter(|(name, _, member, _)| !member || members.contains(name))
                .collect();
                let edges = [
                    ("a", "serde", BUILT_IN),
                    ("a", "proptest", DEVELOPMENT),
                    ("b", "a", BUILT_IN),
                    ("b", "t", DEVELOPMENT),
                ];
                read_whole(said_graph(root, &packages, &edges).as_bytes()).expect("read")
            };
        let all = ["a", "b", "t"];
        let base = read("/base/tree", ("1.0.1", "", "1.0.0"), &all);
        assert_eq!(
            differing(&base, &read("/repository", ("1.0.1", "", "1.0.0"), &all)),
            BTreeMap::new()
        );
        // `a`'s node names serde by its version: it differs too.
        let both = set(&["+a 0.1.0", "+serde 1.0.2", "-a 0.1.0", "-serde 1.0.1"]);
        assert_eq!(
            differing(&base, &read("/repository", ("1.0.2", "", "1.0.0"), &all)),
            BTreeMap::from([("a".to_owned(), both.clone()), ("b".to_owned(), both)])
        );
        let featured = set(&["+serde 1.0.1", "-serde 1.0.1"]);
        assert_eq!(
            differing(
                &base,
                &read("/repository", ("1.0.1", "\"derive\"", "1.0.0"), &all)
            ),
            BTreeMap::from([
                ("a".to_owned(), featured.clone()),
                ("b".to_owned(), featured)
            ])
        );
        // `a`'s development dependency moved: `a`'s tests link it, `b`
        // builds `a` without it.
        assert_eq!(
            differing(&base, &read("/repository", ("1.0.1", "", "1.1.0"), &all)),
            BTreeMap::from([(
                "a".to_owned(),
                set(&["+a 0.1.0", "+proptest 1.1.0", "-a 0.1.0", "-proptest 1.0.0"])
            )])
        );
        // A member the base has not: its whole closure is new.
        let added = differing(
            &read("/base/tree", ("1.0.1", "", "1.0.0"), &["t"]),
            &read("/repository", ("1.0.1", "", "1.0.0"), &["a", "t"]),
        );
        assert_eq!(
            added,
            BTreeMap::from([(
                "a".to_owned(),
                set(&["+a 0.1.0", "+proptest 1.0.0", "+serde 1.0.1"])
            )])
        );
        // The graph by IDs, a development edge said so.
        let graph = graph(&read("/r", ("1.0.1", "", "1.0.0"), &all).metadata);
        let b = graph
            .node(&"path+file:///r/crates/b#0.1.0".to_owned())
            .expect("b is a node");
        assert_eq!(
            graph
                .dependencies(b)
                .map(|step| (step.to.clone(), step.relation))
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                ("path+file:///r/crates/a#0.1.0".to_owned(), BUILT_IN),
                ("path+file:///r/crates/t#0.1.0".to_owned(), DEVELOPMENT),
            ])
        );
    }

    /// What the oracle reads a graph as: each package, `p0` to `p9`, with
    /// each it depends on and whether built in -- where an edge is of both
    /// kinds, built in.
    type Model = BTreeMap<String, BTreeMap<String, bool>>;

    /// A graph of up to ten packages, `p0` to `p9`, each edge of a kind: as
    /// the oracle reads it, and as the engine is given it.
    fn graphs() -> impl Strategy<Value = (Model, Graph)> {
        proptest::collection::vec((0usize..10, 0usize..10, any::<bool>()), 0..30).prop_map(
            |edges| {
                let named: Vec<(String, String, bool)> = edges
                    .into_iter()
                    .map(|(from, to, built_in)| (format!("p{from}"), format!("p{to}"), built_in))
                    .collect();
                let nodes: Vec<String> = (0..10).map(|number| format!("p{number}")).collect();
                let mut model: Model = nodes
                    .iter()
                    .map(|node| (node.clone(), BTreeMap::new()))
                    .collect();
                for (from, to, built_in) in &named {
                    *model
                        .entry(from.clone())
                        .or_default()
                        .entry(to.clone())
                        .or_default() |= *built_in;
                }
                let graph = made(
                    nodes,
                    named
                        .into_iter()
                        .map(|(from, to, built_in)| (from, super::relation(built_in), to)),
                );
                (model, graph)
            },
        )
    }

    /// Whether a walk of `model` from `from` reaches `to` as cargo builds
    /// `from`'s tests -- a first edge of any kind, every later edge built
    /// in -- or, where `shipped`, its library: every edge built in. By a
    /// search of the test's own over walks of at most as many edges as
    /// there are packages.
    fn walks_to(model: &Model, (from, to): (&str, &str), shipped: bool) -> bool {
        let mut here: BTreeSet<&str> = model
            .get(from)
            .into_iter()
            .flatten()
            .filter(|(_, built_in)| !shipped || **built_in)
            .map(|(package, _)| package.as_str())
            .collect();
        for _ in 0..model.len() {
            if here.contains(to) {
                return true;
            }
            here = here
                .iter()
                .flat_map(|package| model.get(*package).into_iter().flatten())
                .filter(|(_, built_in)| **built_in)
                .map(|(package, _)| package.as_str())
                .chain(here.iter().copied())
                .collect();
        }
        here.contains(to)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6194. Technique: property over generated graphs
        /// of up to ten packages and thirty edges of both kinds, and a set
        /// of changed packages. Oracle: cargo's build model as walks of the
        /// graph -- a first edge of any kind, every later one built in --
        /// searched by the test itself: the closure is exactly the
        /// packages such a walk reaches but the start, the reverse
        /// exactly the packages such a walk leads from to a changed one,
        /// and what a library ships exactly what a walk of built-in edges
        /// alone reaches.
        #[test]
        fn the_closure_is_cargo_s_and_its_reverse_the_same_rule(
            (model, graph) in graphs(),
            changed in proptest::collection::btree_set(0usize..10, 0..4),
        ) {
            for start in model.keys() {
                let walked: BTreeSet<String> = model
                    .keys()
                    .filter(|to| *to != start && walks_to(&model, (start, to), false))
                    .cloned()
                    .collect();
                prop_assert_eq!(of(&graph, start), walked);
                let shipped: BTreeSet<String> = model
                    .keys()
                    .filter(|to| walks_to(&model, (start, to), true))
                    .cloned()
                    .collect();
                prop_assert_eq!(built(&graph, start), shipped);
            }
            let seeds: BTreeSet<String> =
                changed.iter().map(|number| format!("p{number}")).collect();
            let walked: BTreeSet<String> = model
                .keys()
                .filter(|from| {
                    seeds
                        .iter()
                        .any(|seed| seed != *from && walks_to(&model, (from, seed), false))
                })
                .cloned()
                .collect();
            prop_assert_eq!(
                reaching(&graph, &seeds).into_keys().collect::<BTreeSet<_>>(),
                walked
            );
        }
    }
}
