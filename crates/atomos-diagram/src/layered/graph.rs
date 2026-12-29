// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/graph/mod.rs`; changed by atomos: ordered maps
//! (`BTreeMap`) beside the insertion orders in place of `HashMap`s, an edge
//! keyed by a struct of its two ends and its name in place of a string joined
//! by `\x01`, the graph's own label a third type parameter in place of a
//! `Box<dyn Any>`, the names it makes counted by the graph (`fresh_name`), no
//! `unwrap`, and what the layout does not call (`filter_nodes`, `sinks`,
//! `is_leaf`, the default label factories) not taken.
//!
//! The layout's working graph: directed or undirected, with one edge or
//! many between two nodes, and compound -- a node may hold others, as a
//! cluster holds its members, trimmed to what the layered layout calls.
//!
//! Nodes are named by strings; a node's and an edge's label are the
//! caller's types, the graph's own label a third, so that what a layout
//! keeps about the whole graph is typed, not looked up by its type at run
//! time. Every collection is ordered: the maps are `BTreeMap`s and each
//! iteration the layout reads goes in insertion order, kept beside them,
//! so that the same graph built the same way is walked the same way in
//! every process -- no hasher's seed reaches an order. The names a layout
//! makes for its dummy nodes are counted by the graph itself
//! ([`Graph::fresh_name`]), never by a counter of the process, so that a
//! layout's dummies are named the same whatever ran before it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// An edge: from `v` to `w`, and its name where many edges join the same
/// two nodes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Edge {
    /// The node it leaves.
    pub(crate) v: String,
    /// The node it enters.
    pub(crate) w: String,
    /// Its name among the edges between the same two nodes.
    pub(crate) name: Option<String>,
}

impl Edge {
    /// The unnamed edge from `v` to `w`: for the tests, which name edges
    /// by their ends.
    #[cfg(test)]
    pub(crate) fn new(v: impl Into<String>, w: impl Into<String>) -> Self {
        Self {
            v: v.into(),
            w: w.into(),
            name: None,
        }
    }

    /// The edge from `v` to `w` named `name`: for the tests, which name
    /// edges by their ends.
    #[cfg(test)]
    pub(crate) fn with_name(
        v: impl Into<String>,
        w: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            v: v.into(),
            w: w.into(),
            name: Some(name.into()),
        }
    }
}

impl fmt::Display for Edge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.name {
            Some(name) => write!(formatter, "{}->{}:{}", self.v, self.w, name),
            None => write!(formatter, "{}->{}", self.v, self.w),
        }
    }
}

/// What kind of graph a [`Graph`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GraphOptions {
    /// Whether an edge has a direction.
    pub(crate) directed: bool,
    /// Whether two nodes may be joined by more than one edge, each named.
    pub(crate) multigraph: bool,
    /// Whether a node may hold others.
    pub(crate) compound: bool,
}

impl Default for GraphOptions {
    fn default() -> Self {
        Self {
            directed: true,
            multigraph: false,
            compound: false,
        }
    }
}

/// An edge's key: its ends, in order where the graph is undirected, and
/// its name -- three fields, never one string joined by a separator a name
/// could hold, so that two edges have one key only when they are one edge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EdgeKey {
    v: String,
    w: String,
    name: Option<String>,
}

impl EdgeKey {
    fn of(directed: bool, v: &str, w: &str, name: Option<&str>) -> Self {
        let (v, w) = if !directed && v > w { (w, v) } else { (v, w) };
        Self {
            v: v.to_owned(),
            w: w.to_owned(),
            name: name.map(str::to_owned),
        }
    }

    fn edge(&self) -> Edge {
        Edge {
            v: self.v.clone(),
            w: self.w.clone(),
            name: self.name.clone(),
        }
    }
}

/// The parent a node at the top of a compound graph has: no node's name,
/// for [`Graph::set_node`] refuses a name holding a control character.
const GRAPH_NODE: &str = "\x00";

/// A node's edges and neighbours on one side, in insertion order.
#[derive(Debug, Clone, Default)]
struct Side {
    /// The edges, in the order they were set.
    edges: Vec<EdgeKey>,
    /// Each neighbour with the number of edges to it.
    counts: BTreeMap<String, usize>,
    /// The neighbours, in the order the first edge to each was set.
    neighbours: Vec<String>,
}

impl Side {
    fn add(&mut self, key: EdgeKey, neighbour: &str) {
        self.edges.push(key);
        let count = self.counts.entry(neighbour.to_owned()).or_insert(0);
        if *count == 0 {
            self.neighbours.push(neighbour.to_owned());
        }
        *count += 1;
    }

    fn remove(&mut self, key: &EdgeKey, neighbour: &str) {
        self.edges.retain(|kept| kept != key);
        // Every edge a side keeps has counted its neighbour once, so the
        // count is there and at least one.
        let count = self.counts.entry(neighbour.to_owned()).or_insert(1);
        *count -= 1;
        if *count == 0 {
            self.counts.remove(neighbour);
            self.neighbours.retain(|kept| kept != neighbour);
        }
    }
}

/// A graph whose nodes are named by strings, with labels of the caller's
/// types: `N` a node's, `E` an edge's and `G` the graph's own.
pub(crate) struct Graph<N = (), E = (), G = ()> {
    options: GraphOptions,
    label: G,
    /// Each node's label, which a node set without one lacks.
    nodes: BTreeMap<String, Option<N>>,
    /// The nodes, in the order they were set.
    node_order: Vec<String>,
    /// Each node's parent, [`GRAPH_NODE`] at the top.
    parent: BTreeMap<String, String>,
    /// Each node's children in the order they were given it, and the top's
    /// under [`GRAPH_NODE`].
    children: BTreeMap<String, Vec<String>>,
    /// Each node's incoming side.
    incoming: BTreeMap<String, Side>,
    /// Each node's outgoing side.
    outgoing: BTreeMap<String, Side>,
    /// Each edge's label, which an edge set without one lacks.
    edges: BTreeMap<EdgeKey, Option<E>>,
    /// The edges, in the order they were set.
    edge_order: Vec<EdgeKey>,
    /// How many names [`Graph::fresh_name`] has made.
    names_made: u64,
}

impl<N, E, G: Default> Graph<N, E, G> {
    /// A directed graph with one edge at most between two nodes, and no
    /// node holding another.
    pub(crate) fn new() -> Self {
        Self::with_options(GraphOptions::default())
    }

    /// An empty graph of the kind `options` says.
    pub(crate) fn with_options(options: GraphOptions) -> Self {
        let mut children = BTreeMap::new();
        if options.compound {
            children.insert(GRAPH_NODE.to_owned(), Vec::new());
        }
        Self {
            options,
            label: G::default(),
            nodes: BTreeMap::new(),
            node_order: Vec::new(),
            parent: BTreeMap::new(),
            children,
            incoming: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            edges: BTreeMap::new(),
            edge_order: Vec::new(),
            names_made: 0,
        }
    }
}

impl<N, E, G> Graph<N, E, G> {
    /// Whether two nodes may be joined by more than one edge.
    pub(crate) fn is_multigraph(&self) -> bool {
        self.options.multigraph
    }

    /// Whether a node may hold others.
    pub(crate) fn is_compound(&self) -> bool {
        self.options.compound
    }

    /// The graph's own label.
    pub(crate) fn graph_label(&self) -> &G {
        &self.label
    }

    /// The graph's own label, to change.
    pub(crate) fn graph_label_mut(&mut self) -> &mut G {
        &mut self.label
    }

    /// Sets the graph's own label.
    pub(crate) fn set_graph_label(&mut self, label: G) {
        self.label = label;
    }

    /// A name no node of the graph has: `prefix` and a number, the graph's
    /// own count of the names it has made, so that a layout names its
    /// dummies the same whatever ran before it.
    pub(crate) fn fresh_name(&mut self, prefix: &str) -> String {
        loop {
            let name = format!("{prefix}{}", self.names_made);
            self.names_made += 1;
            if !self.has_node(&name) {
                return name;
            }
        }
    }

    /// How many nodes it has.
    pub(crate) fn node_count(&self) -> usize {
        self.node_order.len()
    }

    /// Every node, in the order they were set.
    pub(crate) fn nodes(&self) -> Vec<String> {
        self.node_order.clone()
    }

    /// The nodes no edge enters, in the order they were set.
    pub(crate) fn sources(&self) -> Vec<String> {
        self.node_order
            .iter()
            .filter(|v| {
                self.incoming
                    .get(v.as_str())
                    .is_none_or(|side| side.edges.is_empty())
            })
            .cloned()
            .collect()
    }

    /// Sets node `v`, with `label` where it is given and with none where it
    /// is not; a node set again keeps its label where none is given.
    ///
    /// # Panics
    ///
    /// Where `v` holds a control character, of which the top's own name is
    /// made: a programming error, for every name the layout sets is an
    /// element's id or a name it made.
    pub(crate) fn set_node(&mut self, v: impl Into<String>, label: Option<N>) -> &mut Self {
        let v = v.into();
        assert!(
            !v.chars().any(char::is_control),
            "a node's name holds no control character, of which the top's own name is made: {v:?}"
        );
        if let Some(kept) = self.nodes.get_mut(&v) {
            if label.is_some() {
                *kept = label;
            }
            return self;
        }
        self.nodes.insert(v.clone(), label);
        self.node_order.push(v.clone());
        if self.options.compound {
            self.parent.insert(v.clone(), GRAPH_NODE.to_owned());
            self.children
                .entry(GRAPH_NODE.to_owned())
                .or_default()
                .push(v.clone());
            self.children.entry(v.clone()).or_default();
        }
        self.incoming.entry(v.clone()).or_default();
        self.outgoing.entry(v).or_default();
        self
    }

    /// Node `v`'s label.
    pub(crate) fn node(&self, v: &str) -> Option<&N> {
        self.nodes.get(v).and_then(Option::as_ref)
    }

    /// Node `v`'s label, to change.
    pub(crate) fn node_mut(&mut self, v: &str) -> Option<&mut N> {
        self.nodes.get_mut(v).and_then(Option::as_mut)
    }

    /// Whether it has node `v`.
    pub(crate) fn has_node(&self, v: &str) -> bool {
        self.nodes.contains_key(v)
    }

    /// Removes node `v` and every edge it has; its children go to its
    /// parent. Its label, where it had one.
    pub(crate) fn remove_node(&mut self, v: &str) -> Option<N> {
        if !self.has_node(v) {
            return None;
        }
        let mut incident: Vec<EdgeKey> = Vec::new();
        for side in [self.incoming.get(v), self.outgoing.get(v)]
            .into_iter()
            .flatten()
        {
            for key in &side.edges {
                if !incident.contains(key) {
                    incident.push(key.clone());
                }
            }
        }
        for key in incident {
            self.remove_edge_by_key(&key);
        }
        if let Some(parent) = self.parent.remove(v) {
            // A node is the child of one parent alone, so none of `v`'s
            // children is its parent's yet.
            let siblings = self.children.remove(v).unwrap_or_default();
            for child in &siblings {
                self.parent.insert(child.clone(), parent.clone());
            }
            let kept = self.children.entry(parent).or_default();
            kept.retain(|kept| kept != v);
            kept.extend(siblings);
        }
        self.incoming.remove(v);
        self.outgoing.remove(v);
        self.node_order.retain(|kept| kept != v);
        self.nodes.remove(v).flatten()
    }

    /// Makes `parent` node `v`'s parent, or the top its parent where it is
    /// `None`; either node is set where the graph lacks it.
    ///
    /// # Panics
    ///
    /// Where the graph is not compound, or `parent` is `v` or lies below it:
    /// each a programming error, for the layout sets parents only in a
    /// compound graph and only from a tree its caller's clusters were
    /// checked to be.
    pub(crate) fn set_parent(&mut self, v: &str, parent: Option<&str>) -> &mut Self {
        assert!(
            self.options.compound,
            "a node is given a parent only in a compound graph"
        );
        let parent = parent.unwrap_or(GRAPH_NODE);
        if parent != GRAPH_NODE && !self.has_node(parent) {
            self.set_node(parent, None);
        }
        if !self.has_node(v) {
            self.set_node(v, None);
        }
        let mut ancestor = Some(parent).filter(|&above| above != GRAPH_NODE);
        while let Some(above) = ancestor {
            assert!(
                above != v,
                "{parent:?} is no parent of {v:?}: the nodes' parents form a tree"
            );
            ancestor = self.parent(above);
        }
        // Every node of a compound graph has a parent, the top at least
        // ([`Graph::set_node`]), and is among its children alone: the old
        // parent is always there, and the default never taken.
        let old = self
            .parent
            .insert(v.to_owned(), parent.to_owned())
            .unwrap_or_default();
        self.children
            .entry(old)
            .or_default()
            .retain(|kept| kept != v);
        self.children
            .entry(parent.to_owned())
            .or_default()
            .push(v.to_owned());
        self
    }

    /// Node `v`'s parent: none at the top, or in a graph that is not
    /// compound.
    pub(crate) fn parent(&self, v: &str) -> Option<&str> {
        self.parent
            .get(v)
            .map(String::as_str)
            .filter(|&parent| parent != GRAPH_NODE)
    }

    /// Node `v`'s children, or the nodes at the top where `v` is `None`, in
    /// the order they were given it; in a graph that is not compound, every
    /// node is at the top.
    pub(crate) fn children(&self, v: Option<&str>) -> Vec<String> {
        if !self.options.compound {
            return if v.is_none() {
                self.nodes()
            } else {
                Vec::new()
            };
        }
        self.children
            .get(v.unwrap_or(GRAPH_NODE))
            .cloned()
            .unwrap_or_default()
    }

    /// The nodes with an edge into `v`, in the order the first such edge was
    /// set; none where the graph lacks `v`.
    pub(crate) fn predecessors(&self, v: &str) -> Option<Vec<String>> {
        self.incoming.get(v).map(|side| side.neighbours.clone())
    }

    /// The nodes an edge from `v` enters, in the order the first such edge
    /// was set; none where the graph lacks `v`.
    pub(crate) fn successors(&self, v: &str) -> Option<Vec<String>> {
        self.outgoing.get(v).map(|side| side.neighbours.clone())
    }

    /// The predecessors and then the successors of `v`, each once.
    pub(crate) fn neighbours(&self, v: &str) -> Option<Vec<String>> {
        let mut seen = BTreeSet::new();
        let neighbours = self
            .predecessors(v)?
            .into_iter()
            .chain(self.successors(v)?)
            .filter(|neighbour| seen.insert(neighbour.clone()))
            .collect();
        Some(neighbours)
    }

    /// Every edge, in the order they were set.
    pub(crate) fn edges(&self) -> Vec<Edge> {
        self.edge_order.iter().map(EdgeKey::edge).collect()
    }

    /// Sets the edge from `v` to `w` named `name`, with `label` where it is
    /// given and with none where it is not, setting either node the graph
    /// lacks without a label; an edge set again keeps its label where none
    /// is given.
    ///
    /// # Panics
    ///
    /// Where a name is given in a graph that is no multigraph: a
    /// programming error.
    pub(crate) fn set_edge(
        &mut self,
        v: impl Into<String>,
        w: impl Into<String>,
        label: Option<E>,
        name: Option<&str>,
    ) -> &mut Self {
        let v = v.into();
        let w = w.into();
        let key = EdgeKey::of(self.options.directed, &v, &w, name);
        if let Some(kept) = self.edges.get_mut(&key) {
            if label.is_some() {
                *kept = label;
            }
            return self;
        }
        assert!(
            self.options.multigraph || name.is_none(),
            "an edge is named only in a multigraph"
        );
        self.set_node(v.as_str(), None);
        self.set_node(w.as_str(), None);
        self.edges.insert(key.clone(), label);
        self.edge_order.push(key.clone());
        let (from, to) = (key.v.clone(), key.w.clone());
        self.side(&to, Direction::Incoming).add(key.clone(), &from);
        self.side(&from, Direction::Outgoing).add(key.clone(), &to);
        if !self.options.directed {
            self.side(&from, Direction::Incoming).add(key.clone(), &to);
            self.side(&to, Direction::Outgoing).add(key, &from);
        }
        self
    }

    /// Node `v`'s side in `direction`.
    fn side(&mut self, v: &str, direction: Direction) -> &mut Side {
        let sides = match direction {
            Direction::Incoming => &mut self.incoming,
            Direction::Outgoing => &mut self.outgoing,
        };
        sides.entry(v.to_owned()).or_default()
    }

    /// The label of the edge from `v` to `w` named `name`.
    pub(crate) fn edge(&self, v: &str, w: &str, name: Option<&str>) -> Option<&E> {
        self.edges
            .get(&EdgeKey::of(self.options.directed, v, w, name))
            .and_then(Option::as_ref)
    }

    /// The label of edge `edge`.
    pub(crate) fn edge_by_obj(&self, edge: &Edge) -> Option<&E> {
        self.edge(&edge.v, &edge.w, edge.name.as_deref())
    }

    /// The label of the edge from `v` to `w` named `name`, to change.
    pub(crate) fn edge_mut(&mut self, v: &str, w: &str, name: Option<&str>) -> Option<&mut E> {
        self.edges
            .get_mut(&EdgeKey::of(self.options.directed, v, w, name))
            .and_then(Option::as_mut)
    }

    /// Whether it has the edge from `v` to `w` named `name`.
    pub(crate) fn has_edge(&self, v: &str, w: &str, name: Option<&str>) -> bool {
        self.edges
            .contains_key(&EdgeKey::of(self.options.directed, v, w, name))
    }

    /// Removes the edge from `v` to `w` named `name`: its label, where it
    /// had one.
    pub(crate) fn remove_edge(&mut self, v: &str, w: &str, name: Option<&str>) -> Option<E> {
        self.remove_edge_by_key(&EdgeKey::of(self.options.directed, v, w, name))
    }

    fn remove_edge_by_key(&mut self, key: &EdgeKey) -> Option<E> {
        let label = self.edges.remove(key)?;
        self.edge_order.retain(|kept| kept != key);
        let (from, to) = (key.v.as_str(), key.w.as_str());
        self.side(to, Direction::Incoming).remove(key, from);
        self.side(from, Direction::Outgoing).remove(key, to);
        if !self.options.directed {
            self.side(from, Direction::Incoming).remove(key, to);
            self.side(to, Direction::Outgoing).remove(key, from);
        }
        label
    }

    /// The edges into `v`, from `u` alone where it is given, in the order
    /// they were set; none where the graph lacks `v`.
    pub(crate) fn in_edges(&self, v: &str, u: Option<&str>) -> Option<Vec<Edge>> {
        let side = self.incoming.get(v)?;
        Some(
            side.edges
                .iter()
                .filter(|key| u.is_none_or(|u| key.v == u))
                .map(EdgeKey::edge)
                .collect(),
        )
    }

    /// The edges out of `v`, into `w` alone where it is given, in the order
    /// they were set; none where the graph lacks `v`.
    pub(crate) fn out_edges(&self, v: &str, w: Option<&str>) -> Option<Vec<Edge>> {
        let side = self.outgoing.get(v)?;
        Some(
            side.edges
                .iter()
                .filter(|key| w.is_none_or(|w| key.w == w))
                .map(EdgeKey::edge)
                .collect(),
        )
    }

    /// The edges into and then out of `v`, between it and `w` alone where
    /// it is given.
    pub(crate) fn node_edges(&self, v: &str, w: Option<&str>) -> Option<Vec<Edge>> {
        let mut edges = self.in_edges(v, w)?;
        edges.extend(self.out_edges(v, w)?);
        Some(edges)
    }

    /// Sets an edge between each two nodes of `nodes` that follow each
    /// other, each with `label`: for the tests, which build graphs path by
    /// path.
    #[cfg(test)]
    #[expect(
        clippy::needless_pass_by_value,
        reason = "graphlib's signature, which the tests call with a literal label or none"
    )]
    pub(crate) fn set_path(&mut self, nodes: &[&str], label: Option<E>) -> &mut Self
    where
        E: Clone,
    {
        for (v, w) in nodes.iter().zip(nodes.iter().skip(1)) {
            self.set_edge(*v, *w, label.clone(), None);
        }
        self
    }
}

/// Which of a node's sides.
#[derive(Debug, Clone, Copy)]
enum Direction {
    /// The edges that enter it.
    Incoming,
    /// The edges that leave it.
    Outgoing,
}

#[cfg(test)]
impl<N, E, G: Default> Default for Graph<N, E, G> {
    fn default() -> Self {
        Self::new()
    }
}

impl<N, E, G> fmt::Debug for Graph<N, E, G> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Graph")
            .field("options", &self.options)
            .field("nodes", &self.node_order)
            .field("edges", &self.edge_order)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{Edge, Graph, GraphOptions};

    // Ported from dagre's `src/graph/tests.rs`, itself ported from
    // graphlib.js's `graph-test.ts`: every test of a method kept.

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_new_graph_has_no_nodes() {
        let g: Graph<i32, i32> = Graph::new();
        assert_eq!(g.node_count(), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_new_graph_has_no_edges() {
        let g: Graph<i32, i32> = Graph::new();
        assert_eq!(g.edges().len(), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_new_graph_is_not_a_multigraph() {
        let g: Graph<i32, i32> = Graph::new();
        assert!(!g.is_multigraph());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_new_graph_is_not_compound() {
        let g: Graph<i32, i32> = Graph::new();
        assert!(!g.is_compound());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_multigraph_is_made_when_asked() {
        let g: Graph<i32, i32> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        assert!(g.is_multigraph());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_compound_graph_is_made_when_asked() {
        let g: Graph<i32, i32> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        assert!(g.is_compound());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_a_node_adds_it_to_the_graph() {
        let mut g: Graph<&str, ()> = Graph::new();
        g.set_node("a", None);
        assert!(g.has_node("a"));
        assert_eq!(g.node_count(), 1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_a_node_with_a_label_keeps_the_label() {
        let mut g: Graph<i32, ()> = Graph::new();
        g.set_node("a", Some(42));
        assert_eq!(g.node("a"), Some(&42));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_a_node_again_replaces_its_label() {
        let mut g: Graph<i32, ()> = Graph::new();
        g.set_node("a", Some(1));
        g.set_node("a", Some(2));
        assert_eq!(g.node("a"), Some(&2));
        assert_eq!(g.node_count(), 1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_a_node_again_keeps_its_label_when_given_none() {
        let mut g: Graph<i32, ()> = Graph::new();
        g.set_node("a", Some(42));
        g.set_node("a", None);
        assert_eq!(g.node("a"), Some(&42));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_absent_node_has_no_label() {
        let g: Graph<i32, ()> = Graph::new();
        assert_eq!(g.node("a"), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_a_node_takes_it_from_the_graph() {
        let mut g: Graph<i32, ()> = Graph::new();
        g.set_node("a", Some(1));
        g.remove_node("a");
        assert!(!g.has_node("a"));
        assert_eq!(g.node_count(), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_a_node_returns_its_label() {
        let mut g: Graph<i32, ()> = Graph::new();
        g.set_node("a", Some(42));
        assert_eq!(g.remove_node("a"), Some(42));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_a_node_removes_its_edges() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        g.remove_node("b");
        assert_eq!(g.edges().len(), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_an_absent_node_returns_nothing() {
        let mut g: Graph<i32, ()> = Graph::new();
        assert_eq!(g.remove_node("a"), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn every_node_set_is_listed_by_nodes() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_node("a", None);
        g.set_node("b", None);
        let mut nodes = g.nodes();
        nodes.sort();
        assert_eq!(nodes, vec!["a", "b"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_sources_are_the_nodes_without_incoming_edges() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        let mut sources = g.sources();
        sources.sort();
        assert_eq!(sources, vec!["a"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_an_edge_adds_it_to_the_graph() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        assert!(g.has_edge("a", "b", None));
        assert_eq!(g.edges().len(), 1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_an_edge_adds_its_absent_ends() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        assert!(g.has_node("a"));
        assert!(g.has_node("b"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_an_edge_with_a_label_keeps_the_label() {
        let mut g: Graph<(), i32> = Graph::new();
        g.set_edge("a", "b", Some(42), None);
        assert_eq!(g.edge("a", "b", None), Some(&42));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_an_edge_again_replaces_its_label() {
        let mut g: Graph<(), i32> = Graph::new();
        g.set_edge("a", "b", Some(1), None);
        g.set_edge("a", "b", Some(2), None);
        assert_eq!(g.edge("a", "b", None), Some(&2));
        assert_eq!(g.edges().len(), 1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_an_edge_again_keeps_its_label_when_given_none() {
        let mut g: Graph<(), i32> = Graph::new();
        g.set_edge("a", "b", Some(42), None);
        g.set_edge("a", "b", None, None);
        assert_eq!(g.edge("a", "b", None), Some(&42));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_absent_edge_has_no_label() {
        let g: Graph<(), i32> = Graph::new();
        assert_eq!(g.edge("a", "b", None), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_an_edge_takes_it_from_the_graph() {
        let mut g: Graph<(), i32> = Graph::new();
        g.set_edge("a", "b", Some(42), None);
        g.remove_edge("a", "b", None);
        assert!(!g.has_edge("a", "b", None));
        assert_eq!(g.edges().len(), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_an_edge_returns_its_label() {
        let mut g: Graph<(), i32> = Graph::new();
        g.set_edge("a", "b", Some(42), None);
        assert_eq!(g.remove_edge("a", "b", None), Some(42));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_an_edge_keeps_its_ends() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.remove_edge("a", "b", None);
        assert!(g.has_node("a"));
        assert!(g.has_node("b"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn every_edge_set_is_listed_by_edges() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        assert_eq!(g.edges().len(), 2);
        assert_eq!(g.edges().len(), 2);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_directed_edge_does_not_run_backwards() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        assert!(g.has_edge("a", "b", None));
        assert!(!g.has_edge("b", "a", None));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn in_edges_list_every_edge_into_the_node() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("c", "b", None, None);
        let in_e = g.in_edges("b", None).unwrap();
        assert_eq!(in_e.len(), 2);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn in_edges_from_a_given_source_list_only_those() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("c", "b", None, None);
        let in_e = g.in_edges("b", Some("a")).unwrap();
        assert_eq!(in_e.len(), 1);
        assert_eq!(in_e[0].v, "a");
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn out_edges_list_every_edge_out_of_the_node() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("a", "c", None, None);
        let out_e = g.out_edges("a", None).unwrap();
        assert_eq!(out_e.len(), 2);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn out_edges_to_a_given_target_list_only_those() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("a", "c", None, None);
        let out_e = g.out_edges("a", Some("b")).unwrap();
        assert_eq!(out_e.len(), 1);
        assert_eq!(out_e[0].w, "b");
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn node_edges_list_every_edge_at_the_node() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("c", "b", None, None);
        let edges = g.node_edges("b", None).unwrap();
        assert_eq!(edges.len(), 2);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_predecessors_are_the_tails_of_incoming_edges() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("c", "b", None, None);
        let mut preds = g.predecessors("b").unwrap();
        preds.sort();
        assert_eq!(preds, vec!["a", "c"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_successors_are_the_heads_of_outgoing_edges() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("a", "c", None, None);
        let mut succs = g.successors("a").unwrap();
        succs.sort();
        assert_eq!(succs, vec!["b", "c"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_neighbours_are_the_nodes_joined_either_way() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("c", "a", None, None);
        let mut neighbours = g.neighbours("a").unwrap();
        neighbours.sort();
        assert_eq!(neighbours, vec!["b", "c"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_undirected_edge_is_seen_both_ways() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            directed: false,
            ..Default::default()
        });
        g.set_edge("a", "b", None, None);
        assert!(g.has_edge("a", "b", None));
        assert!(g.has_edge("b", "a", None));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn undirected_predecessors_and_successors_are_the_same() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            directed: false,
            ..Default::default()
        });
        g.set_edge("a", "b", None, None);
        let preds = g.predecessors("b").unwrap();
        let succs = g.successors("b").unwrap();
        assert_eq!(preds, succs);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_multigraph_keeps_named_edges_between_the_same_ends() {
        let mut g: Graph<(), i32> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", Some(1), Some("x"));
        g.set_edge("a", "b", Some(2), Some("y"));
        assert_eq!(g.edge("a", "b", Some("x")), Some(&1));
        assert_eq!(g.edge("a", "b", Some("y")), Some(&2));
        assert_eq!(g.edges().len(), 2);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_one_named_edge_keeps_the_others() {
        let mut g: Graph<(), i32> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", Some(1), Some("x"));
        g.set_edge("a", "b", Some(2), Some("y"));
        g.remove_edge("a", "b", Some("x"));
        assert!(!g.has_edge("a", "b", Some("x")));
        assert!(g.has_edge("a", "b", Some("y")));
        assert_eq!(g.edges().len(), 1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_a_parent_moves_the_node_under_it() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_node("a", None);
        g.set_node("b", None);
        g.set_parent("b", Some("a"));
        assert_eq!(g.parent("b"), Some("a"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_children_are_the_nodes_set_under_a_parent() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_node("a", None);
        g.set_node("b", None);
        g.set_node("c", None);
        g.set_parent("b", Some("a"));
        g.set_parent("c", Some("a"));
        let mut children = g.children(Some("a"));
        children.sort();
        assert_eq!(children, vec!["b", "c"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_node_under_a_parent_leaves_the_top_level() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_node("a", None);
        g.set_node("b", None);
        g.set_parent("b", Some("a"));
        let mut top = g.children(None);
        top.sort();
        assert_eq!(top, vec!["a"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_new_node_has_no_parent() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_node("a", None);
        assert_eq!(g.parent("a"), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_no_parent_moves_the_node_to_the_root() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_node("a", None);
        g.set_node("b", None);
        g.set_parent("b", Some("a"));
        g.set_parent("b", None);
        assert_eq!(g.parent("b"), None);
        assert_eq!(g.children(Some("a")), Vec::<String>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_a_parent_moves_its_child_to_the_grandparent() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_node("a", None);
        g.set_node("b", None);
        g.set_node("c", None);
        g.set_parent("b", Some("a"));
        g.set_parent("c", Some("b"));
        g.remove_node("b");
        // c should be reparented to a
        assert_eq!(g.parent("c"), Some("a"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_a_parent_adds_both_absent_nodes() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_parent("b", Some("a"));
        assert!(g.has_node("a"));
        assert!(g.has_node("b"));
        assert_eq!(g.parent("b"), Some("a"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_a_path_joins_each_node_to_the_next() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_path(&["a", "b", "c"], None);
        assert!(g.has_edge("a", "b", None));
        assert!(g.has_edge("b", "c", None));
        assert!(!g.has_edge("a", "c", None));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_node_label_is_changed_in_place() {
        let mut g: Graph<i32, ()> = Graph::new();
        g.set_node("a", Some(1));
        *g.node_mut("a").unwrap() = 42;
        assert_eq!(g.node("a"), Some(&42));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_a_node_twice_alike_keeps_one_node() {
        let mut g: Graph<&str, ()> = Graph::new();
        g.set_node("a", Some("foo"));
        g.set_node("a", Some("foo"));
        assert_eq!(g.node("a"), Some(&"foo"));
        assert_eq!(g.node_count(), 1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_empty_graph_lists_no_nodes() {
        let g: Graph<(), ()> = Graph::new();
        assert_eq!(g.nodes(), Vec::<String>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_a_node_twice_returns_nothing_the_second_time() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_node("a", None);
        g.remove_node("a");
        let result = g.remove_node("a");
        assert_eq!(result, None);
        assert!(!g.has_node("a"));
        assert_eq!(g.node_count(), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_isolated_node_is_a_source() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_path(&["a", "b", "c"], None);
        g.set_node("d", None);
        let mut sources = g.sources();
        sources.sort();
        assert_eq!(sources, vec!["a", "d"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    #[should_panic(expected = "a node is given a parent only in a compound graph")]
    fn setting_a_parent_panics_outside_a_compound_graph() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_parent("a", Some("b"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_another_parent_moves_the_node_there() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_parent("a", Some("parent"));
        g.set_parent("a", Some("parent2"));
        assert_eq!(g.parent("a"), Some("parent2"));
        assert_eq!(g.children(Some("parent")), Vec::<String>::new());
        assert_eq!(g.children(Some("parent2")), vec!["a"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_no_parent_twice_leaves_the_node_at_the_top_level() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_parent("a", Some("parent"));
        g.set_parent("a", None);
        g.set_parent("a", None);
        assert_eq!(g.parent("a"), None);
        let mut top = g.children(None);
        top.sort();
        assert_eq!(top, vec!["a", "parent"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_graph_not_compound_has_no_parents() {
        let g: Graph<(), ()> = Graph::new();
        assert_eq!(g.parent("a"), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_absent_node_has_no_parent() {
        let g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        assert_eq!(g.parent("a"), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_node_parent_is_the_one_last_set() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_node("a", None);
        g.set_node("parent", None);
        g.set_parent("a", Some("parent"));
        assert_eq!(g.parent("a"), Some("parent"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_new_compound_node_has_no_children() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_node("a", None);
        assert_eq!(g.children(Some("a")), Vec::<String>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_node_of_a_graph_not_compound_has_no_children() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_node("a", None);
        assert_eq!(g.children(Some("a")), Vec::<String>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_top_level_of_a_graph_not_compound_holds_every_node() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_node("a", None);
        g.set_node("b", None);
        let mut children = g.children(None);
        children.sort();
        assert_eq!(children, vec!["a", "b"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn nodes_added_by_setting_their_parent_are_its_children() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_parent("a", Some("parent"));
        g.set_parent("b", Some("parent"));
        let mut children = g.children(Some("parent"));
        children.sort();
        assert_eq!(children, vec!["a", "b"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_top_level_lists_every_node_without_a_parent() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_node("a", None);
        g.set_node("b", None);
        g.set_node("c", None);
        g.set_node("parent", None);
        g.set_parent("a", Some("parent"));
        let mut top = g.children(None);
        top.sort();
        assert_eq!(top, vec!["b", "c", "parent"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_a_node_takes_it_out_of_the_node_tree() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_parent("c", Some("b"));
        g.set_parent("b", Some("a"));
        g.remove_node("b");
        assert_eq!(g.parent("b"), None);
        assert_eq!(g.children(Some("b")), Vec::<String>::new());
        // "a" should no longer list "b" as child
        let a_children = g.children(Some("a"));
        assert!(!a_children.contains(&"b".to_string()));
        // "c" gets reparented to "a"
        assert_eq!(g.parent("c"), Some("a"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_absent_node_has_no_predecessors() {
        let g: Graph<(), ()> = Graph::new();
        assert_eq!(g.predecessors("a"), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_self_loop_makes_a_node_its_own_predecessor() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        g.set_edge("a", "a", None, None);
        let mut preds = g.predecessors("a").unwrap();
        preds.sort();
        assert_eq!(preds, vec!["a"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_absent_node_has_no_successors() {
        let g: Graph<(), ()> = Graph::new();
        assert_eq!(g.successors("a"), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_self_loop_makes_a_node_its_own_successor() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        g.set_edge("a", "a", None, None);
        let mut succs = g.successors("a").unwrap();
        succs.sort();
        assert_eq!(succs, vec!["a", "b"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_node_without_outgoing_edges_has_no_successors() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        let succs = g.successors("c").unwrap();
        assert_eq!(succs, Vec::<String>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_absent_node_has_no_neighbours() {
        let g: Graph<(), ()> = Graph::new();
        assert_eq!(g.neighbours("a"), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_self_loop_makes_a_node_its_own_neighbour() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        g.set_edge("a", "a", None, None);
        let mut neighbours = g.neighbours("a").unwrap();
        neighbours.sort();
        assert_eq!(neighbours, vec!["a", "b"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_empty_graph_has_no_edges() {
        let g: Graph<(), ()> = Graph::new();
        assert_eq!(g.edges(), Vec::<Edge>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_a_path_gives_each_edge_the_label() {
        let mut g: Graph<(), i32> = Graph::new();
        g.set_path(&["a", "b", "c"], Some(42));
        assert_eq!(g.edge("a", "b", None), Some(&42));
        assert_eq!(g.edge("b", "c", None), Some(&42));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_named_edge_leaves_the_unnamed_edge_absent() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", None, Some("name"));
        assert!(!g.has_edge("a", "b", None));
        assert!(g.has_edge("a", "b", Some("name")));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    #[should_panic(expected = "an edge is named only in a multigraph")]
    fn naming_an_edge_panics_outside_a_multigraph() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, Some("name"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_undirected_edge_label_is_read_from_both_ends() {
        let mut g: Graph<(), i32> = Graph::with_options(GraphOptions {
            directed: false,
            ..Default::default()
        });
        g.set_edge("a", "b", Some(42), None);
        assert_eq!(g.edge("a", "b", None), Some(&42));
        assert_eq!(g.edge("b", "a", None), Some(&42));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_an_absent_edge_changes_nothing() {
        let mut g: Graph<(), ()> = Graph::new();
        g.remove_edge("a", "b", None);
        assert!(!g.has_edge("a", "b", None));
        assert_eq!(g.edges().len(), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_the_only_edge_leaves_its_ends_without_neighbours() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.remove_edge("a", "b", None);
        assert_eq!(g.successors("a").unwrap(), Vec::<String>::new());
        assert_eq!(g.neighbours("a").unwrap(), Vec::<String>::new());
        assert_eq!(g.predecessors("b").unwrap(), Vec::<String>::new());
        assert_eq!(g.neighbours("b").unwrap(), Vec::<String>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn removing_one_of_two_parallel_edges_keeps_the_ends_neighbours() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", None, None);
        g.set_edge("a", "b", None, Some("foo"));
        g.remove_edge("a", "b", None);
        assert!(g.has_edge("a", "b", Some("foo")));
        assert_eq!(g.successors("a").unwrap(), vec!["b"]);
        assert_eq!(g.neighbours("a").unwrap(), vec!["b"]);
        assert_eq!(g.predecessors("b").unwrap(), vec!["a"]);
        assert_eq!(g.neighbours("b").unwrap(), vec!["a"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_undirected_edge_is_removed_by_its_ends_reversed() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            directed: false,
            ..Default::default()
        });
        g.set_edge("h", "g", None, None);
        g.remove_edge("g", "h", None);
        assert_eq!(g.neighbours("g").unwrap(), Vec::<String>::new());
        assert_eq!(g.neighbours("h").unwrap(), Vec::<String>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_absent_node_has_no_in_edges() {
        let g: Graph<(), ()> = Graph::new();
        assert_eq!(g.in_edges("a", None), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_source_has_no_in_edges() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        let in_e = g.in_edges("a", None).unwrap();
        assert_eq!(in_e, Vec::<Edge>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn in_edges_list_every_parallel_edge() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", None, None);
        g.set_edge("a", "b", None, Some("bar"));
        g.set_edge("a", "b", None, Some("foo"));
        let in_e = g.in_edges("a", None).unwrap();
        assert_eq!(in_e, Vec::<Edge>::new());
        let in_b = g.in_edges("b", None).unwrap();
        assert_eq!(in_b.len(), 3);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_absent_node_has_no_out_edges() {
        let g: Graph<(), ()> = Graph::new();
        assert_eq!(g.out_edges("a", None), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn each_node_of_a_path_but_the_last_has_one_out_edge() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        let out_a = g.out_edges("a", None).unwrap();
        assert_eq!(out_a.len(), 1);
        assert_eq!(out_a[0].v, "a");
        assert_eq!(out_a[0].w, "b");
        let out_b = g.out_edges("b", None).unwrap();
        assert_eq!(out_b.len(), 1);
        let out_c = g.out_edges("c", None).unwrap();
        assert_eq!(out_c, Vec::<Edge>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn out_edges_list_every_parallel_edge() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", None, None);
        g.set_edge("a", "b", None, Some("bar"));
        g.set_edge("a", "b", None, Some("foo"));
        let out_a = g.out_edges("a", None).unwrap();
        assert_eq!(out_a.len(), 3);
        let out_b = g.out_edges("b", None).unwrap();
        assert_eq!(out_b, Vec::<Edge>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_absent_node_has_no_node_edges() {
        let g: Graph<(), ()> = Graph::new();
        assert_eq!(g.node_edges("a", None), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn node_edges_hold_both_in_and_out_edges() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        let ne_a = g.node_edges("a", None).unwrap();
        assert_eq!(ne_a.len(), 1);
        let ne_b = g.node_edges("b", None).unwrap();
        assert_eq!(ne_b.len(), 2);
        let ne_c = g.node_edges("c", None).unwrap();
        assert_eq!(ne_c.len(), 1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn node_edges_list_every_parallel_edge_at_both_ends() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", None, None);
        g.set_edge("a", "b", None, Some("bar"));
        g.set_edge("a", "b", None, Some("foo"));
        let ne_a = g.node_edges("a", None).unwrap();
        assert_eq!(ne_a.len(), 3);
        let ne_b = g.node_edges("b", None).unwrap();
        assert_eq!(ne_b.len(), 3);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_undirected_node_has_as_many_in_edges_as_out_edges() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            directed: false,
            ..Default::default()
        });
        g.set_edge("a", "b", None, None);
        let in_b = g.in_edges("b", None).unwrap();
        let out_b = g.out_edges("b", None).unwrap();
        assert_eq!(in_b.len(), out_b.len());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn undirected_neighbours_are_the_nodes_joined_to_it() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            directed: false,
            ..Default::default()
        });
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        let mut neighbours = g.neighbours("b").unwrap();
        neighbours.sort();
        assert_eq!(neighbours, vec!["a", "c"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_the_graph_label_replaces_it() {
        let mut g: Graph<(), (), String> = Graph::new();
        g.set_graph_label("foo".to_string());
        assert_eq!(g.graph_label(), "foo");
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_new_graph_label_is_its_type_default() {
        let g: Graph<(), (), String> = Graph::new();
        assert_eq!(g.graph_label(), "");
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_node_set_without_a_label_has_none() {
        let mut g: Graph<&str, ()> = Graph::new();
        g.set_node("a", None);
        assert!(g.has_node("a"));
        assert_eq!(g.node("a"), None);
        assert_eq!(g.node_count(), 1);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_numeral_node_name_is_kept_as_written() {
        // In Rust, node IDs are always strings. This test verifies
        // that "1" as a string key works correctly.
        let mut g: Graph<(), ()> = Graph::new();
        g.set_node("1", None);
        assert!(g.has_node("1"));
        assert_eq!(g.nodes(), vec!["1"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_a_parent_adds_an_absent_child() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_node("parent", None);
        g.set_parent("a", Some("parent"));
        assert!(g.has_node("a"));
        assert_eq!(g.parent("a"), Some("parent"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_no_parent_puts_both_at_the_top_level() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_parent("a", Some("parent"));
        g.set_parent("a", None);
        assert_eq!(g.parent("a"), None);
        let mut top = g.children(None);
        top.sort();
        assert_eq!(top, vec!["a", "parent"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn numeral_names_take_parents_as_written() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_parent("2", Some("1"));
        g.set_parent("3", Some("2"));
        assert_eq!(g.parent("2"), Some("1"));
        assert_eq!(g.parent("3"), Some("2"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    #[should_panic(expected = "the nodes' parents form a tree")]
    fn setting_a_parent_that_closes_a_cycle_panics() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_parent("c", Some("b"));
        g.set_parent("b", Some("a"));
        g.set_parent("a", Some("c"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_absent_compound_node_has_no_children() {
        let g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        // node "a" does not exist
        assert_eq!(g.children(Some("a")), Vec::<String>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_absent_node_of_a_graph_not_compound_has_no_children() {
        let g: Graph<(), ()> = Graph::new();
        assert_eq!(g.children(Some("a")), Vec::<String>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_a_named_edge_again_keeps_its_label_when_given_none() {
        let mut g: Graph<(), &str> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", Some("value"), Some("name"));
        g.set_edge("a", "b", None, Some("name"));
        // After setting with None, the old value should still be retained
        assert_eq!(g.edge("a", "b", Some("name")), Some(&"value"));
        assert!(g.has_edge("a", "b", Some("name")));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_undirected_edge_of_numeral_names_is_seen_both_ways() {
        // Tests undirected edges where id has different order than stringified id
        let mut g: Graph<(), &str> = Graph::with_options(GraphOptions {
            directed: false,
            ..Default::default()
        });
        g.set_edge("9", "10", Some("foo"), None);
        assert!(g.has_edge("9", "10", None));
        assert!(g.has_edge("10", "9", None));
        assert_eq!(g.edge("9", "10", None), Some(&"foo"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_edge_of_numeral_names_keeps_them_as_written() {
        let mut g: Graph<(), &str> = Graph::new();
        g.set_edge("1", "2", Some("foo"), None);
        let edges = g.edges();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].v, "1");
        assert_eq!(edges[0].w, "2");
        assert_eq!(g.edge("1", "2", None), Some(&"foo"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_named_edge_of_numeral_names_keeps_them_as_written() {
        let mut g: Graph<(), &str> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("1", "2", Some("foo"), Some("3"));
        assert_eq!(g.edge("1", "2", Some("3")), Some(&"foo"));
        let edges = g.edges();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].v, "1");
        assert_eq!(edges[0].w, "2");
        assert_eq!(edges[0].name, Some("3".to_string()));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_absent_edge_has_no_label_named_or_not() {
        let g: Graph<(), i32> = Graph::new();
        assert_eq!(g.edge("a", "b", None), None);
        assert_eq!(g.edge("a", "b", Some("foo")), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_named_edge_label_is_read_by_its_name_only() {
        let mut g: Graph<(), i32> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", Some(42), Some("foo"));
        assert_eq!(g.edge("a", "b", Some("foo")), Some(&42));
        assert_eq!(g.edge("a", "b", None), None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_edge_label_is_read_by_its_descriptor() {
        let mut g: Graph<(), &str> = Graph::new();
        g.set_edge("a", "b", Some("value"), None);
        let edge = Edge::new("a", "b");
        assert_eq!(g.edge_by_obj(&edge), Some(&"value"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_named_edge_label_is_read_by_its_descriptor() {
        let mut g: Graph<(), &str> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", Some("value"), Some("name"));
        let edge = Edge::with_name("a", "b", "name");
        assert_eq!(g.edge_by_obj(&edge), Some(&"value"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_named_edge_is_removed_by_its_name() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", None, Some("foo"));
        g.remove_edge("a", "b", Some("foo"));
        assert!(!g.has_edge("a", "b", Some("foo")));
        assert_eq!(g.edges().len(), 0);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn in_edges_name_both_ends_of_each_edge_into_the_node() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        assert_eq!(g.in_edges("a", None).unwrap().len(), 0);
        let in_b = g.in_edges("b", None).unwrap();
        assert_eq!(in_b.len(), 1);
        assert_eq!(in_b[0].v, "a");
        assert_eq!(in_b[0].w, "b");
        let in_c = g.in_edges("c", None).unwrap();
        assert_eq!(in_c.len(), 1);
        assert_eq!(in_c[0].v, "b");
        assert_eq!(in_c[0].w, "c");
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn in_edges_from_a_source_hold_every_parallel_edge() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", None, None);
        g.set_edge("a", "b", None, Some("foo"));
        g.set_edge("a", "c", None, None);
        g.set_edge("b", "c", None, None);
        g.set_edge("z", "a", None, None);
        g.set_edge("z", "b", None, None);
        assert_eq!(g.in_edges("a", Some("b")).unwrap().len(), 0);
        let in_b_from_a = g.in_edges("b", Some("a")).unwrap();
        assert_eq!(in_b_from_a.len(), 2);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn out_edges_name_both_ends_of_each_edge_from_the_node() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        let out_a = g.out_edges("a", None).unwrap();
        assert_eq!(out_a.len(), 1);
        assert_eq!(out_a[0].v, "a");
        assert_eq!(out_a[0].w, "b");
        let out_b = g.out_edges("b", None).unwrap();
        assert_eq!(out_b.len(), 1);
        assert_eq!(out_b[0].v, "b");
        assert_eq!(out_b[0].w, "c");
        let out_c = g.out_edges("c", None).unwrap();
        assert_eq!(out_c, Vec::<Edge>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn out_edges_to_a_target_hold_every_parallel_edge() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", None, None);
        g.set_edge("a", "b", None, Some("foo"));
        g.set_edge("a", "c", None, None);
        g.set_edge("b", "c", None, None);
        g.set_edge("z", "a", None, None);
        g.set_edge("z", "b", None, None);
        let out_a_to_b = g.out_edges("a", Some("b")).unwrap();
        assert_eq!(out_a_to_b.len(), 2);
        let out_b_to_a = g.out_edges("b", Some("a")).unwrap();
        assert_eq!(out_b_to_a, Vec::<Edge>::new());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn node_edges_between_two_nodes_hold_every_parallel_edge() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("a", "b", None, None);
        g.set_edge("a", "b", None, Some("foo"));
        g.set_edge("a", "c", None, None);
        g.set_edge("b", "c", None, None);
        g.set_edge("z", "a", None, None);
        g.set_edge("z", "b", None, None);
        let ne_a_b = g.node_edges("a", Some("b")).unwrap();
        assert_eq!(ne_a_b.len(), 2);
        let ne_b_a = g.node_edges("b", Some("a")).unwrap();
        assert_eq!(ne_b_a.len(), 2);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn the_graph_label_is_changed_in_place() {
        let mut g: Graph<(), (), i32> = Graph::new();
        g.set_graph_label(42);
        *g.graph_label_mut() = 99;
        assert_eq!(*g.graph_label(), 99);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_edge_label_is_changed_in_place() {
        let mut g: Graph<(), i32> = Graph::new();
        g.set_edge("a", "b", Some(1), None);
        *g.edge_mut("a", "b", None).unwrap() = 42;
        assert_eq!(g.edge("a", "b", None), Some(&42));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn setting_an_edge_without_a_label_keeps_the_edge_and_label() {
        let mut g: Graph<(), &str> = Graph::new();
        g.set_edge("a", "b", Some("foo"), None);
        g.set_edge("a", "b", None, None);
        // Rust behaviour: None does not overwrite existing value
        assert_eq!(g.edge("a", "b", None), Some(&"foo"));
        assert!(g.has_edge("a", "b", None));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn edges_name_both_ends_of_every_edge() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_edge("a", "b", None, None);
        g.set_edge("b", "c", None, None);
        let mut edges = g.edges();
        edges.sort_by(|a, b| a.v.cmp(&b.v).then(a.w.cmp(&b.w)));
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[0].v, "a");
        assert_eq!(edges[0].w, "b");
        assert_eq!(edges[1].v, "b");
        assert_eq!(edges[1].w, "c");
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn an_edge_is_displayed_as_its_ends_and_name() {
        let edge = Edge::new("a", "b");
        assert_eq!(format!("{edge}"), "a->b");
        let e2 = Edge::with_name("a", "b", "foo");
        assert_eq!(format!("{e2}"), "a->b:foo");
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_default_graph_is_a_new_graph() {
        let g1: Graph<(), ()> = Graph::new();
        let g2: Graph<(), ()> = Graph::default();
        assert_eq!(g1.node_count(), g2.node_count());
        assert_eq!(g1.edges(), g2.edges());
        assert_eq!(g1.is_multigraph(), g2.is_multigraph());
        assert_eq!(g1.is_compound(), g2.is_compound());
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
    #[test]
    fn a_graph_debug_output_names_the_graph_and_direction() {
        let g: Graph<i32, i32> = Graph::new();
        let debug = format!("{g:?}");
        assert!(debug.contains("Graph"));
        assert!(debug.contains("directed"));
    }

    // What atomos's graph has beyond graphlib's: its own count of fresh
    // names, its refusals and its sides seen from both ends.

    /// Verifies: REQ-DIAGRAM-43. Technique: partition. Oracle: specification.
    #[test]
    fn fresh_name_skips_every_name_the_graph_has() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_node("_d0", None);
        g.set_node("_d1", None);
        assert_eq!(g.fresh_name("_d"), "_d2");
        g.set_node("_d3", None);
        assert_eq!(g.fresh_name("_d"), "_d4");
        assert!(!g.has_node("_d4"));
    }

    /// Verifies: REQ-DIAGRAM-43. Technique: metamorphic. Oracle: specification.
    #[test]
    fn fresh_names_are_the_same_for_graphs_built_the_same_way() {
        let built = || {
            let mut g: Graph<(), ()> = Graph::new();
            g.set_edge("a", "_x1", None, None);
            g
        };
        let mut first = built();
        let mut other: Graph<(), ()> = Graph::new();
        let made_before: Vec<String> = (0..5).map(|_| other.fresh_name("_x")).collect();
        let mut second = built();
        let names =
            |g: &mut Graph<(), ()>| -> Vec<String> { (0..3).map(|_| g.fresh_name("_x")).collect() };
        assert_eq!(made_before.len(), 5);
        assert_eq!(names(&mut first), vec!["_x0", "_x2", "_x3"]);
        assert_eq!(names(&mut second), vec!["_x0", "_x2", "_x3"]);
    }

    /// Verifies: REQ-DIAGRAM-43. Technique: partition. Oracle: specification.
    #[test]
    #[should_panic(expected = "a node's name holds no control character")]
    fn a_node_name_with_a_control_character_panics() {
        let mut g: Graph<(), ()> = Graph::new();
        g.set_node("a\u{0}", None);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
    #[test]
    #[should_panic(expected = "the nodes' parents form a tree")]
    fn making_a_node_its_own_parent_panics() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_parent("a", Some("a"));
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: specification.
    #[test]
    fn an_undirected_edge_is_seen_and_removed_from_both_ends() {
        let mut g: Graph<(), u8> = Graph::with_options(GraphOptions {
            directed: false,
            ..Default::default()
        });
        g.set_edge("b", "a", Some(7), None);
        let edge = Edge::new("a", "b");
        for end in ["a", "b"] {
            assert_eq!(g.in_edges(end, None), Some(vec![edge.clone()]));
            assert_eq!(g.out_edges(end, None), Some(vec![edge.clone()]));
        }
        assert_eq!(g.predecessors("a"), Some(vec!["b".to_string()]));
        assert_eq!(g.successors("a"), Some(vec!["b".to_string()]));
        assert_eq!(g.predecessors("b"), Some(vec!["a".to_string()]));
        assert_eq!(g.successors("b"), Some(vec!["a".to_string()]));
        assert_eq!(g.remove_edge("b", "a", None), Some(7));
        for end in ["a", "b"] {
            assert_eq!(g.node_edges(end, None), Some(Vec::new()));
            assert_eq!(g.neighbours(end), Some(Vec::new()));
        }
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: state transition. Oracle: specification.
    #[test]
    fn removing_a_node_gives_its_children_to_its_parent() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            compound: true,
            ..Default::default()
        });
        g.set_parent("b", Some("a"));
        g.set_parent("c", Some("b"));
        g.set_parent("d", Some("b"));
        g.remove_node("b");
        assert_eq!(g.parent("c"), Some("a"));
        assert_eq!(g.parent("d"), Some("a"));
        assert_eq!(g.children(Some("a")), vec!["c", "d"]);
        assert_eq!(g.children(None), vec!["a"]);
    }

    /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
    #[test]
    fn removing_a_node_with_a_self_loop_removes_the_loop_once() {
        let mut g: Graph<(), u8> = Graph::new();
        g.set_edge("a", "a", Some(1), None);
        g.set_edge("a", "b", Some(2), None);
        assert_eq!(g.remove_node("a"), None);
        assert_eq!(g.edges(), Vec::<Edge>::new());
        assert_eq!(g.predecessors("b"), Some(Vec::new()));
        assert_eq!(g.nodes(), vec!["b"]);
    }

    /// Verifies: REQ-DIAGRAM-43. Technique: partition. Oracle: specification.
    #[test]
    fn nodes_and_edges_come_in_insertion_order() {
        let mut g: Graph<(), ()> = Graph::with_options(GraphOptions {
            multigraph: true,
            ..Default::default()
        });
        g.set_edge("z", "a", None, Some("second"));
        g.set_edge("z", "a", None, Some("first"));
        g.set_node("m", None);
        assert_eq!(g.nodes(), vec!["z", "a", "m"]);
        assert_eq!(g.sources(), vec!["z", "m"]);
        assert_eq!(
            g.edges(),
            vec![
                Edge::with_name("z", "a", "second"),
                Edge::with_name("z", "a", "first")
            ]
        );
    }
}
