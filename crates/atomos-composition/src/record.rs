// SPDX-License-Identifier: Apache-2.0

//! The composition record: one graph of what a build delivers, the
//! attributes of its nodes, and the one text both are kept in (decision
//! 0264 points 1 and 7, decision 0275 point 5, Q-328; decision 0279 is
//! proposed).
//!
//! **What the record holds by construction.** [`Builder::build`] and
//! [`Composition::read`] refuse a composition that breaks the vocabulary,
//! so a record that exists is sound in these respects, whoever made it --
//! each a rule of decision 0264's, of class C, construction
//! ([`Error::rule`]):
//!
//! - every file has **one owner**, the component that ships it -- a
//!   package's list, a resource, a build product -- by one `contains` edge
//!   (C-COMPOSITION-1);
//! - every edge is one its derivation may draw ([`crate::Derivation`]'s
//!   grammar), with its evidence where the derivation needs one, and the
//!   groups are exactly the interfaces with members, each met by one of
//!   them (C-COMPOSITION-7);
//! - every owned object is claimed by **one resource**, and every resource
//!   claims the object it is identified by (decision 0275 point 1: two
//!   exclusive claims are a contradiction), beside the resources that
//!   contribute it to an owner's aggregate, as many as there are (point 4,
//!   roadmap M3.136); no resource claims an account or
//!   a group a base or a package makes, by the derivation `accounts`
//!   ([`crate::Accounts`]) (C-COMPOSITION-8);
//! - a file's **writer**, at most one beside its owner, is a resource that
//!   claims the file's path and decides it over a package's: the file's
//!   owner is a Debian package or atomos's own; whoever claims a path that
//!   is a file of the system tree owns it or writes it (decision 0275 point
//!   5 (b), §11c's one writer, Q-099): owner and writer are two facts; a
//!   resource's **provenance** -- the module instances that
//!   declared it, the outermost first -- is an attribute, never an edge
//!   (point 5 (d)): `built-from` stays the build's pedigree the bill of
//!   materials reads (C-COMPOSITION-9);
//! - every node's text reads back as the node (C-COMPOSITION-10).
//!
//! What a member is reached from is the graph's to answer -- a closure from
//! an artefact, a chain for why -- so a component no root reaches is held,
//! and the checks of every artefact (roadmap M15.67) say so.
//!
//! **The text.** A record is written as
//!
//! ```text
//! atomos-composition
//! graph <bytes>
//! <the graph's canonical form, atomos-graph's, exactly that many bytes>
//! attributes <n>
//! <node>\t<attribute>\t<value>     n lines, by node and attribute
//! ```
//!
//! with each node by its rank in the graph: `kind` (a file's
//! [`FileKind`]), `writer` (a file's writer, by its rank), `provenance`
//! (the module instances' ranks, separated by spaces) and `sha256` (a
//! package's, a crate's or a file's digest, in lower-case hexadecimal).
//! [`Composition::read`] accepts exactly what [`Composition::canonical`]
//! writes, so [`Composition::digest`], the SHA-256 of the text, names one
//! composition.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_graph::{Graph, Relation};
use atomos_objects::{NormalPath, Object, decimal};

use crate::declaration::{Declared, Resource};
use crate::footprint::Claim;
use crate::node::{Component, File, Intent, Interface, NoNode, Node, Tree};
use crate::reason::{Derivation, Kind, Reason};

/// The record's first line: what it is, by its name alone -- no number of
/// a form, as none is written before 1.0 (Q-535).
const HEADER: &str = "atomos-composition";

/// What a file is, as the readers that draw its edges tell it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileKind {
    /// A directory.
    Directory,
    /// A symbolic link.
    SymbolicLink,
    /// An ELF program: an interpreter or a fixed address.
    Executable,
    /// An ELF shared object without an interpreter.
    SharedObject,
    /// A file that starts with `#!`.
    Script,
    /// Anything else.
    Data,
}

impl FileKind {
    /// Every kind, once.
    pub const EVERY: [Self; 6] = [
        Self::Directory,
        Self::SymbolicLink,
        Self::Executable,
        Self::SharedObject,
        Self::Script,
        Self::Data,
    ];

    /// The word the record writes the kind with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::SymbolicLink => "symbolic-link",
            Self::Executable => "executable",
            Self::SharedObject => "shared-object",
            Self::Script => "script",
            Self::Data => "data",
        }
    }
}

/// What the record says of a node besides its edges. Each attribute is
/// held by the kinds of node it can describe ([`Error::Attribute`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Attributes {
    /// A file's kind.
    pub kind: Option<FileKind>,
    /// A file's writer: the resource that decides its content over the
    /// package's that ships it.
    pub writer: Option<Node>,
    /// A resource's provenance: the module instances that declared it, the
    /// outermost first -- and, for a resource two chains declared, every
    /// instance of both once, in the nodes' order ([`Builder::declared`]).
    pub provenance: Vec<Node>,
    /// A package's, a crate's or a file's SHA-256.
    pub sha256: Option<[u8; 32]>,
}

impl Attributes {
    /// These attributes and `other`'s, each attribute given by one of them
    /// or alike by both, the provenance of two chains joined; none where
    /// another attribute is given two different values.
    fn joined(self, other: Self) -> Option<Self> {
        /// The one value of an attribute both give, or `Err` where they
        /// give two.
        fn one<T: PartialEq>(left: Option<T>, right: Option<T>) -> Result<Option<T>, ()> {
            match (left, right) {
                (Some(left), Some(right)) if left != right => Err(()),
                (left, right) => Ok(left.or(right)),
            }
        }
        // One chain is kept as it is; two are one set, in the nodes' order,
        // which is the same whichever chain is drawn first.
        let provenance = match (self.provenance.is_empty(), other.provenance.is_empty()) {
            (true, _) => other.provenance,
            (_, true) => self.provenance,
            _ if self.provenance == other.provenance => self.provenance,
            _ => {
                let mut both = self.provenance;
                both.extend(other.provenance);
                both.sort();
                both.dedup();
                both
            }
        };
        Some(Self {
            kind: one(self.kind, other.kind).ok()?,
            writer: one(self.writer, other.writer).ok()?,
            provenance,
            sha256: one(self.sha256, other.sha256).ok()?,
        })
    }
}

atomos_error::error! {
    /// Why a composition cannot be made. Each refusal holds one of decision
    /// 0264's rules ([`Error::rule`]).
    #[derive(Debug)]
    pub enum Error {
        /// The graph refused: an edge to a node not given.
        #[error("the composition's graph cannot be made")]
        Graph(#[source] Box<atomos_graph::Error<Node>>),

        /// A node whose text reads back as another node.
        #[error("the node {node} is written \"{text}\", which reads back as {read}")]
        Spelling {
            /// The node, by its structure.
            node: String,
            /// Its text.
            text: String,
            /// What the text reads back as, by its structure.
            read: String,
        },

        /// A node whose text reads as no node.
        #[error("the node {node} has no text of its own")]
        Unspelled {
            /// The node, by its structure.
            node: String,
            /// Why its text reads as none.
            #[source]
            cause: NoNode,
        },

        /// An edge its derivation may not draw.
        #[error("\"{from} {relation} {to}\" is no edge {derivation} draws")]
        Inadmissible {
            /// Where it starts.
            from: String,
            /// Its relation.
            relation: Relation,
            /// Where it ends.
            to: String,
            /// What it says derived it.
            derivation: &'static str,
        },

        /// An edge whose derivation needs evidence and has none.
        #[error("\"{from} {relation} {to}\" says no evidence, which {derivation} needs")]
        Evidence {
            /// Where it starts.
            from: String,
            /// Its relation.
            relation: Relation,
            /// Where it ends.
            to: String,
            /// Its derivation.
            derivation: &'static str,
        },

        /// A group that is not an interface with members, each met by one.
        #[error("{node} is no interface met by one of its members, but is held as a group of {needed}")]
        Group {
            /// The node.
            node: String,
            /// What it needs of its members, 0 for none.
            needed: usize,
        },

        /// A file no component ships.
        #[error("{file} has no owner: no component contains it")]
        Unowned {
            /// The file.
            file: String,
        },

        /// A file two components ship.
        #[error("{file} has two owners, {first} and {second}")]
        Owners {
            /// The file.
            file: String,
            /// One owner.
            first: String,
            /// The other.
            second: String,
        },

        /// An object no resource claims.
        #[error("{object} is claimed by no resource")]
        Unclaimed {
            /// The object.
            object: String,
        },

        /// An object two resources claim.
        #[error("{object} is claimed by two resources, {first} and {second}")]
        Claims {
            /// The object.
            object: String,
            /// One claimant.
            first: String,
            /// The other.
            second: String,
        },

        /// A resource that does not claim the object it is identified by.
        #[error("{resource} does not claim the object it is identified by")]
        Identity {
            /// The resource.
            resource: String,
        },

        /// A path claimed by a resource that neither owns nor writes its file.
        #[error("{resource} claims {object}, but neither ships nor writes {file}")]
        Claimant {
            /// The resource.
            resource: String,
            /// The path it claims.
            object: String,
            /// The file at that path.
            file: String,
        },

        /// A node given one attribute twice, with two different values.
        #[error("{node} is given one attribute twice, with two different values")]
        Attributes {
            /// The node.
            node: String,
        },

        /// An attribute of a node of a kind that cannot have it.
        #[error("{node} cannot have the attribute {attribute}")]
        Attribute {
            /// The node.
            node: String,
            /// The attribute's word.
            attribute: &'static str,
        },

        /// Attributes of a node the graph does not hold.
        #[error("{node} has attributes, but is no node of the composition")]
        Absent {
            /// The node.
            node: String,
        },

        /// A writer that is no resource of the graph, does not claim the
        /// file's path, or writes a file no package ships.
        #[error(
            "{writer} cannot be the writer of {file}: a writer is a resource that claims the file's \
             path and decides it over a package's"
        )]
        Writer {
            /// The file.
            file: String,
            /// The writer named.
            writer: String,
        },

        /// A resource that writes a file a package ships without saying it
        /// takes the package's file's place (decision 0275 point 5 (b)).
        #[error(
            "{resource} writes {file}, which {package} ships: a resource takes the place of a \
             package's file only where it says `replaces`, and is then its writer beside the \
             package, its owner (decision 0275 point 5 (b))"
        )]
        Unreplaced {
            /// The resource.
            resource: String,
            /// The file.
            file: String,
            /// The package that ships it.
            package: String,
        },

        /// A resource that says it takes the place of a package's file where no
        /// package ships one.
        #[error(
            "{resource} says it replaces {file}, which no package ships: it is the file's owner, \
             and says no `replaces`"
        )]
        NothingReplaced {
            /// The resource.
            resource: String,
            /// The file.
            file: String,
        },

        /// A resource for an account or a group a base or a package makes, by
        /// the derivation `accounts`: a module states a need on it instead
        /// (decision 0026 as decision 0300 amends it, [`crate::Accounts`]).
        #[error("{resource} declares {object}, which {maker} makes: a module needs it instead")]
        Made {
            /// The resource.
            resource: String,
            /// The account or group.
            object: String,
            /// A package interface that makes it.
            maker: String,
        },

        /// A provenance that names no module instance of the graph.
        #[error(
            "the provenance of {resource} names {instance}, which is no module instance of the composition"
        )]
        Provenance {
            /// The resource.
            resource: String,
            /// What it names.
            instance: String,
        },
    }
}

impl Error {
    /// The rule of decision 0264 the refusal holds, each of class C
    /// (construction): `C-COMPOSITION-1` one owner for every file, `-7` the
    /// grammar, `-8` one claimant for every object, `-9` writers, provenance
    /// and attributes, `-10` every node's own text.
    #[must_use]
    pub fn rule(&self) -> &'static str {
        match self {
            Self::Unowned { .. } | Self::Owners { .. } => "C-COMPOSITION-1",
            Self::Graph(_)
            | Self::Inadmissible { .. }
            | Self::Evidence { .. }
            | Self::Group { .. } => "C-COMPOSITION-7",
            Self::Unclaimed { .. }
            | Self::Claims { .. }
            | Self::Identity { .. }
            | Self::Claimant { .. }
            | Self::Made { .. } => "C-COMPOSITION-8",
            Self::Attributes { .. }
            | Self::Attribute { .. }
            | Self::Absent { .. }
            | Self::Writer { .. }
            | Self::Unreplaced { .. }
            | Self::NothingReplaced { .. }
            | Self::Provenance { .. } => "C-COMPOSITION-9",
            Self::Spelling { .. } | Self::Unspelled { .. } => "C-COMPOSITION-10",
        }
    }

    /// The class of the rule, by decision 0264's table of checks: `C`,
    /// construction, for every refusal of the record -- what a record that
    /// exists holds. The held findings of classes `P` and `S` are the
    /// checks' of every artefact (roadmap M15.67), never the record's.
    #[must_use]
    pub fn class(&self) -> &'static str {
        match self {
            Self::Graph(_)
            | Self::Spelling { .. }
            | Self::Unspelled { .. }
            | Self::Inadmissible { .. }
            | Self::Evidence { .. }
            | Self::Group { .. }
            | Self::Unowned { .. }
            | Self::Owners { .. }
            | Self::Unclaimed { .. }
            | Self::Claims { .. }
            | Self::Identity { .. }
            | Self::Claimant { .. }
            | Self::Attributes { .. }
            | Self::Attribute { .. }
            | Self::Absent { .. }
            | Self::Writer { .. }
            | Self::Made { .. }
            | Self::Unreplaced { .. }
            | Self::NothingReplaced { .. }
            | Self::Provenance { .. } => "C",
        }
    }
}

/// What a composition is made from: nodes, edges and attributes, in any
/// order. An interface with members becomes a group that one of them meets;
/// one without is a node, which the checks of every artefact report.
#[derive(Debug, Clone, Default)]
pub struct Builder {
    nodes: Vec<Node>,
    edges: Vec<(Node, Relation, Node, Reason)>,
    attributes: Vec<(Node, Attributes)>,
}

impl Builder {
    /// Nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A node. Given twice, it is one node.
    pub fn node(&mut self, node: Node) -> &mut Self {
        self.nodes.push(node);
        self
    }

    /// An edge, drawn for its reason. The same edge drawn for two reasons
    /// keeps the first in their order (decision 0159); each reason is held
    /// to the grammar, the one kept and the ones dropped alike.
    pub fn edge(&mut self, from: Node, relation: Relation, to: Node, reason: Reason) -> &mut Self {
        self.edges.push((from, relation, to, reason));
        self
    }

    /// A node's attributes. Given more than once, they are joined: each
    /// attribute given by one of them, or alike by several, is the node's
    /// -- a file's kind from its package's list, its writer from the
    /// resource that writes it --; one attribute given two different values
    /// refuses the composition ([`Error::Attributes`]).
    pub fn attributes(&mut self, node: Node, attributes: Attributes) -> &mut Self {
        self.attributes.push((node, attributes));
        self
    }

    /// A resource as declared, drawn as the composition holds it (decision
    /// 0275 point 5 (b) to (d)): its component, containing every object it
    /// claims exclusively and every one it contributes where its kind's
    /// aggregate holds it ([`crate::ResourceKind::aggregate`]); the module
    /// instances of its provenance, the outermost first, its attribute; and,
    /// for a file or a link, the system tree's file at its path --
    /// contained, the resource its owner, or, where it says `replaces`,
    /// written: the resource its writer beside the package that ships it,
    /// which stays its owner. Whether that is sound the record says as it is
    /// built, by the package's list the composition holds: a file a package
    /// ships that a resource writes without `replaces`
    /// ([`Error::Unreplaced`]), `replaces` where no package ships the file
    /// ([`Error::NothingReplaced`]), and over a file a resource or a build
    /// product ships ([`Error::Writer`]). A download and a command, which
    /// no object identifies, are no component, and draw nothing. A resource
    /// two chains declared -- two lines of a catalogue -- is drawn once for
    /// each, its provenance every instance of both.
    pub fn declared(&mut self, declared: &Declared) -> &mut Self {
        let Some(identity) = declared.resource.identity() else {
            return self;
        };
        let realised = || Reason {
            derivation: Derivation::Realised,
            evidence: String::new(),
        };
        let kind = identity.kind;
        let resource = Node::Component(Component::Resource(identity));
        self.node(resource.clone());
        for claim in declared.resource.footprint().claims {
            let object = match claim {
                Claim::Exclusive(object) => object,
                Claim::Contributes { to, at } if kind.aggregate() == Some(to.clone()) => at,
                Claim::Contributes { .. } => continue,
            };
            let object = Node::Object(object);
            self.node(object.clone()).edge(
                resource.clone(),
                Relation::Contains,
                object,
                realised(),
            );
        }
        let provenance: Vec<Node> = declared
            .provenance
            .frames()
            .iter()
            .map(|frame| Node::Intent(Intent::Module(frame.instance.text().to_owned())))
            .collect();
        for instance in &provenance {
            self.node(instance.clone());
        }
        self.attributes(
            resource.clone(),
            Attributes {
                provenance,
                ..Attributes::default()
            },
        );
        let (path, replaces) = match &declared.resource {
            Resource::File(file) => (&file.path, file.replaces),
            Resource::Link(link) => (&link.path, link.replaces),
            _ => return self,
        };
        let file = Node::File(File {
            tree: Tree::System,
            path: path.path().clone(),
        });
        self.node(file.clone());
        if replaces {
            self.attributes(
                file,
                Attributes {
                    writer: Some(resource),
                    ..Attributes::default()
                },
            )
        } else {
            self.edge(resource, Relation::Contains, file, realised())
        }
    }

    /// The composition.
    ///
    /// # Errors
    ///
    /// [`Error`] for the first thing the module's documentation says a
    /// record holds by construction that this one does not, in the nodes'
    /// and the edges' order; the same whatever order they were given in.
    pub fn build(self) -> Result<Composition, Error> {
        let Self {
            nodes,
            mut edges,
            mut attributes,
        } = self;
        edges.sort();
        for (from, relation, to, reason) in &edges {
            admitted(from, *relation, to, reason)?;
        }
        let given: BTreeSet<&Node> = nodes.iter().collect();
        let groups: BTreeSet<Node> = edges
            .iter()
            .filter(|(from, relation, _, _)| {
                *relation == Relation::HasMember
                    && matches!(from, Node::Interface(_))
                    && given.contains(from)
            })
            .map(|(from, _, _, _)| from.clone())
            .collect();
        let mut graph = atomos_graph::Builder::new();
        for node in nodes {
            if groups.contains(&node) {
                graph.group(node, 1);
            } else {
                graph.node(node);
            }
        }
        for (from, relation, to, reason) in edges {
            graph.edge(from, relation, to, reason);
        }
        let graph = graph
            .build()
            .map_err(|error| Error::Graph(Box::new(error)))?;

        attributes.sort_by(|one, other| one.0.cmp(&other.0));
        let mut kept: BTreeMap<Node, Attributes> = BTreeMap::new();
        for (node, given) in attributes {
            if given == Attributes::default() {
                continue;
            }
            let joined = match kept.remove(&node) {
                None => Some(given),
                Some(before) => before.joined(given),
            };
            let Some(joined) = joined else {
                return Err(Error::Attributes {
                    node: node.to_string(),
                });
            };
            kept.insert(node, joined);
        }
        let composition = Composition {
            graph,
            attributes: kept,
        };
        composition.check()?;
        Ok(composition)
    }
}

/// A composition: its graph and its nodes' attributes, sound in every
/// respect the module's documentation lists.
#[derive(Debug, Clone)]
pub struct Composition {
    graph: Graph<Node, Reason>,
    attributes: BTreeMap<Node, Attributes>,
}

atomos_error::error! {
    /// Why a text is no composition record.
    #[derive(Debug)]
    pub enum Malformed {
        /// A first line that is not the record's name.
        #[error("line 1 of the record: {HEADER:?} was expected")]
        Name,

        /// A line that is not the one the record has there.
        #[error("line {line} of the record: {expected} was expected")]
        Line {
            /// Where, from 1.
            line: usize,
            /// What the record has there.
            expected: &'static str,
        },

        /// The graph's section, which is no graph's canonical form; its line
        /// numbers count from the section's first line, the record's third.
        #[error("the record's graph, whose first line is the record's third, cannot be read")]
        Graph(#[source] atomos_graph::Malformed),

        /// An attribute line that says no attribute of a node of the graph,
        /// out of order, or a second time.
        #[error("line {line} of the record: {why}")]
        Attribute {
            /// Where, from 1.
            line: usize,
            /// What is wrong with it.
            why: &'static str,
        },

        /// A record in the form whose composition is refused.
        #[error("the record holds no sound composition")]
        Refused(#[source] Error),
    }
}

/// The attributes, in their order in a record's line.
const ATTRIBUTES: [&str; 4] = ["kind", "writer", "provenance", "sha256"];

impl Composition {
    /// Its graph, for every analysis atomos-graph has: why a member is
    /// there (a chain from a root), what an artefact holds (a closure).
    #[must_use]
    pub fn graph(&self) -> &Graph<Node, Reason> {
        &self.graph
    }

    /// A node's attributes; `None` where it has none.
    #[must_use]
    pub fn attributes(&self, node: &Node) -> Option<&Attributes> {
        self.attributes.get(node)
    }

    /// A file's owner: the component that ships it. `None` for a node that
    /// is no file of the composition.
    #[must_use]
    pub fn owner(&self, file: &Node) -> Option<&Node> {
        if !matches!(file, Node::File(_)) {
            return None;
        }
        let at = self.graph.node(file)?;
        self.graph
            .dependents(at)
            .find(|step| step.relation == Relation::Contains)
            .map(|step| step.from)
    }

    /// The record's one text (the module's documentation gives the form).
    #[must_use]
    pub fn canonical(&self) -> String {
        let graph = self.graph.canonical();
        let rank = |node: &Node| self.graph.node(node).map_or(0, atomos_graph::Node::index);
        // Writing to a String cannot fail.
        let mut text = String::new();
        let _ = writeln!(text, "{HEADER}");
        let _ = writeln!(text, "graph {}", graph.len());
        text.push_str(&graph);
        let lines: Vec<String> = self
            .attributes
            .iter()
            .flat_map(|(node, attributes)| {
                let at = rank(node);
                let mut lines = Vec::new();
                if let Some(kind) = attributes.kind {
                    lines.push(format!("{at}\tkind\t{}", kind.word()));
                }
                if let Some(writer) = &attributes.writer {
                    lines.push(format!("{at}\twriter\t{}", rank(writer)));
                }
                if !attributes.provenance.is_empty() {
                    let ranks: Vec<String> = attributes
                        .provenance
                        .iter()
                        .map(|instance| rank(instance).to_string())
                        .collect();
                    lines.push(format!("{at}\tprovenance\t{}", ranks.join(" ")));
                }
                if let Some(digest) = attributes.sha256 {
                    lines.push(format!(
                        "{at}\tsha256\t{}",
                        atomos_hexadecimal::encode(digest)
                    ));
                }
                lines
            })
            .collect();
        let _ = writeln!(text, "attributes {}", lines.len());
        for line in lines {
            let _ = writeln!(text, "{line}");
        }
        text
    }

    /// The SHA-256 of [`Composition::canonical`]: one composition's name,
    /// which the build's record takes in (Q-328).
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        atomos_cryptography::digest::content(self.canonical().as_bytes())
    }

    /// The composition a record holds.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a text that is not exactly what
    /// [`Composition::canonical`] writes for a sound composition.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let mut lines = text.split_inclusive('\n');
        if lines.next() != Some(format!("{HEADER}\n").as_str()) {
            return Err(Malformed::Name);
        }
        let length: usize = lines
            .next()
            .and_then(|line| line.strip_prefix("graph "))
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(decimal)
            .ok_or(Malformed::Line {
                line: 2,
                expected: "\"graph <bytes>\" in decimal without a leading zero",
            })?;
        let start = HEADER.len() + 1 + "graph ".len() + length.to_string().len() + 1;
        let section = text
            .get(start..start.saturating_add(length))
            .ok_or(Malformed::Line {
                line: 3,
                expected: "the graph's section, as long as its line says",
            })?;
        let graph: Graph<Node, Reason> = Graph::read(section).map_err(Malformed::Graph)?;
        let base = 3 + section.matches('\n').count();

        let rest = &text[start + length..];
        let mut lines = rest.split_inclusive('\n').enumerate();
        let line = |at: usize| base + at;
        let count: usize = lines
            .next()
            .and_then(|(_, line)| line.strip_prefix("attributes "))
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(decimal)
            .ok_or(Malformed::Line {
                line: line(0),
                expected: "\"attributes <count>\" in decimal without a leading zero",
            })?;
        let nodes: Vec<Node> = graph.nodes().map(|at| graph[at].clone()).collect();
        let mut attributes: BTreeMap<Node, Attributes> = BTreeMap::new();
        let mut before: Option<(usize, usize)> = None;
        for index in 1..=count {
            let Some((at, text)) = lines.next() else {
                return Err(Malformed::Line {
                    line: line(index),
                    expected: "an attribute line where the count says there is one",
                });
            };
            attribute(&nodes, &mut attributes, &mut before, line(at), text)?;
        }
        if lines.next().is_some() {
            return Err(Malformed::Line {
                line: line(count + 1),
                expected: "the end of the record after its attributes",
            });
        }
        let composition = Self { graph, attributes };
        composition.check().map_err(Malformed::Refused)?;
        Ok(composition)
    }

    /// What the module's documentation says a record holds by
    /// construction.
    fn check(&self) -> Result<(), Error> {
        for at in self.graph.nodes() {
            self.check_node(at)?;
        }
        for (node, attributes) in &self.attributes {
            self.check_attributes(node, attributes)?;
        }
        Ok(())
    }

    /// One node: its text, its edges, its group, its owner or claimant.
    fn check_node(&self, at: atomos_graph::Node) -> Result<(), Error> {
        let graph = &self.graph;
        let node = &graph[at];
        let text = node.to_string();
        match Node::read(&text) {
            Ok(read) if read == *node => {}
            Ok(read) => {
                return Err(Error::Spelling {
                    node: format!("{node:?}"),
                    text,
                    read: format!("{read:?}"),
                });
            }
            Err(cause) => {
                return Err(Error::Unspelled {
                    node: format!("{node:?}"),
                    cause,
                });
            }
        }
        let mut members = 0;
        for step in graph.dependencies(at) {
            admitted(step.from, step.relation, step.to, step.reason)?;
            members += usize::from(step.relation == Relation::HasMember);
        }
        let needed = graph.needed(at).unwrap_or(0);
        if needed != usize::from(members > 0) {
            return Err(Error::Group { node: text, needed });
        }
        match node {
            Node::File(_) | Node::Object(_) => self.check_holder(at),
            Node::Component(Component::Resource(resource)) => {
                let identity = Node::Object(resource.object.clone());
                if !graph
                    .dependencies(at)
                    .any(|step| step.relation == Relation::Contains && *step.to == identity)
                {
                    return Err(Error::Identity { resource: text });
                }
                let made = match &resource.object {
                    Object::Account(name) => Interface::Account(name.clone()),
                    Object::Group(name) => Interface::Group(name.clone()),
                    _ => return Ok(()),
                };
                let maker = graph.node(&Node::Interface(made)).and_then(|made| {
                    graph
                        .dependencies(made)
                        .find(|step| step.reason.derivation == Derivation::Accounts)
                });
                match maker {
                    Some(step) => Err(Error::Made {
                        resource: text,
                        object: identity.to_string(),
                        maker: step.to.to_string(),
                    }),
                    None => Ok(()),
                }
            }
            _ => Ok(()),
        }
    }

    /// A file's one owner, an object's one claimant -- beside the resources
    /// that contribute it to their kind's aggregate where the aggregate
    /// holds it ([`crate::ResourceKind::aggregate`], [`atomos_objects::Aggregate::holds`]),
    /// as many as there are; an account's home is no contribution -- and a
    /// claimed path's file shipped or written by its claimant.
    fn check_holder(&self, at: atomos_graph::Node) -> Result<(), Error> {
        let node = &self.graph[at];
        let (exclusive, contributors): (Vec<&Node>, Vec<&Node>) = self
            .graph
            .dependents(at)
            .filter(|step| step.relation == Relation::Contains)
            .map(|step| step.from)
            .partition(|holder| {
                !matches!(holder, Node::Component(Component::Resource(resource))
                    if matches!(node, Node::Object(object)
                        if resource.kind.aggregate().is_some_and(|to| to.holds(object))))
            });
        let file = matches!(node, Node::File(_));
        let package = |holder: &Node| {
            matches!(
                holder,
                Node::Component(Component::Debian(_) | Component::Local(_))
            )
        };
        let resource = |holder: &Node| matches!(holder, Node::Component(Component::Resource(_)));
        match (exclusive.first().copied(), exclusive.get(1).copied()) {
            (None, _) if !contributors.is_empty() => Ok(()),
            (None, _) if file => Err(
                match self
                    .attributes
                    .get(node)
                    .and_then(|attributes| attributes.writer.as_ref())
                {
                    Some(writer) => Error::NothingReplaced {
                        resource: writer.to_string(),
                        file: node.to_string(),
                    },
                    None => Error::Unowned {
                        file: node.to_string(),
                    },
                },
            ),
            (Some(first), Some(second))
                if file
                    && ((resource(first) && package(second))
                        || (package(first) && resource(second))) =>
            {
                let (written, shipped) = if resource(first) {
                    (first, second)
                } else {
                    (second, first)
                };
                Err(Error::Unreplaced {
                    resource: written.to_string(),
                    file: node.to_string(),
                    package: shipped.to_string(),
                })
            }
            (None, _) => Err(Error::Unclaimed {
                object: node.to_string(),
            }),
            (Some(first), Some(second)) if file => Err(Error::Owners {
                file: node.to_string(),
                first: first.to_string(),
                second: second.to_string(),
            }),
            (Some(first), Some(second)) => Err(Error::Claims {
                object: node.to_string(),
                first: first.to_string(),
                second: second.to_string(),
            }),
            (Some(claimant), None) => match node {
                Node::Object(Object::Path(path)) => {
                    let shipped = Node::File(File {
                        tree: Tree::System,
                        path: path.path().clone(),
                    });
                    let writer = self
                        .attributes
                        .get(&shipped)
                        .and_then(|attributes| attributes.writer.as_ref());
                    let owner = self.owner(&shipped);
                    if self.graph.node(&shipped).is_none()
                        || owner == Some(claimant)
                        || writer == Some(claimant)
                    {
                        Ok(())
                    } else if let Some(owner) = owner.filter(|owner| package(owner)) {
                        Err(Error::Unreplaced {
                            resource: claimant.to_string(),
                            file: shipped.to_string(),
                            package: owner.to_string(),
                        })
                    } else {
                        Err(Error::Claimant {
                            resource: claimant.to_string(),
                            object: node.to_string(),
                            file: shipped.to_string(),
                        })
                    }
                }
                _ => Ok(()),
            },
        }
    }

    /// One node's attributes against its kind and the graph.
    fn check_attributes(&self, node: &Node, attributes: &Attributes) -> Result<(), Error> {
        let refused = |attribute| Error::Attribute {
            node: node.to_string(),
            attribute,
        };
        if self.graph.node(node).is_none() {
            return Err(Error::Absent {
                node: node.to_string(),
            });
        }
        let resource = matches!(node, Node::Component(Component::Resource(_)));
        if attributes.kind.is_some() && !matches!(node, Node::File(_)) {
            return Err(refused("kind"));
        }
        if let Some(writer) = &attributes.writer {
            let Node::File(file) = node else {
                return Err(refused("writer"));
            };
            let claims_the_path = file.tree == Tree::System
                && self.graph.node(writer).is_some_and(|at| {
                    self.graph.dependencies(at).any(|step| {
                        step.relation == Relation::Contains
                            && *step.to
                                == Node::Object(Object::Path(NormalPath::from(file.path.clone())))
                    })
                });
            let over_a_package = matches!(
                self.owner(node),
                Some(Node::Component(Component::Debian(_) | Component::Local(_)))
            );
            if !matches!(writer, Node::Component(Component::Resource(_)))
                || !claims_the_path
                || !over_a_package
            {
                return Err(Error::Writer {
                    file: node.to_string(),
                    writer: writer.to_string(),
                });
            }
        }
        if !attributes.provenance.is_empty() {
            if !resource {
                return Err(refused("provenance"));
            }
            for instance in &attributes.provenance {
                if !matches!(instance, Node::Intent(Intent::Module(_)))
                    || self.graph.node(instance).is_none()
                {
                    return Err(Error::Provenance {
                        resource: node.to_string(),
                        instance: instance.to_string(),
                    });
                }
            }
        }
        if attributes.sha256.is_some()
            && !matches!(
                node,
                Node::File(_)
                    | Node::Component(
                        Component::Debian(_) | Component::Local(_) | Component::Crate(_)
                    )
            )
        {
            return Err(refused("sha256"));
        }
        Ok(())
    }
}

/// An edge its derivation may draw, with its evidence where the derivation
/// needs one: the grammar, held to every reason handed over and every one
/// read.
fn admitted(from: &Node, relation: Relation, to: &Node, reason: &Reason) -> Result<(), Error> {
    let derivation = reason.derivation;
    if !derivation.admits(Kind::of(from), relation, Kind::of(to)) {
        return Err(Error::Inadmissible {
            from: from.to_string(),
            relation,
            to: to.to_string(),
            derivation: derivation.word(),
        });
    }
    if derivation.needs_evidence() && reason.evidence.is_empty() {
        return Err(Error::Evidence {
            from: from.to_string(),
            relation,
            to: to.to_string(),
            derivation: derivation.word(),
        });
    }
    Ok(())
}

/// One attribute line of a record, its line feed included, taken into
/// `attributes`; `before` is the node and attribute of the line before it.
fn attribute(
    nodes: &[Node],
    attributes: &mut BTreeMap<Node, Attributes>,
    before: &mut Option<(usize, usize)>,
    line: usize,
    text: &str,
) -> Result<(), Malformed> {
    let refused = |why| Malformed::Attribute { line, why };
    let mut fields = text
        .strip_suffix('\n')
        .ok_or_else(|| refused("the line has no line feed"))?
        .split('\t');
    let (Some(node), Some(attribute), Some(value), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(refused("the line is not <node>\\t<attribute>\\t<value>"));
    };
    let node: usize = decimal(node)
        .filter(|&node| node < nodes.len())
        .ok_or_else(|| refused("the node is no rank of the graph"))?;
    let attribute = ATTRIBUTES
        .iter()
        .position(|word| *word == attribute)
        .ok_or_else(|| refused("no attribute is so named"))?;
    if before.is_some_and(|before| before >= (node, attribute)) {
        return Err(refused("the attribute is not after the one before it"));
    }
    *before = Some((node, attribute));
    let ranked = |text: &str| {
        decimal::<usize>(text)
            .and_then(|rank| nodes.get(rank).cloned())
            .ok_or_else(|| refused("a value is no rank of the graph"))
    };
    let entry = attributes.entry(nodes[node].clone()).or_default();
    match attribute {
        0 => {
            entry.kind = Some(
                FileKind::EVERY
                    .into_iter()
                    .find(|kind| kind.word() == value)
                    .ok_or_else(|| refused("no kind of file is so named"))?,
            );
        }
        1 => entry.writer = Some(ranked(value)?),
        2 => entry.provenance = value.split(' ').map(ranked).collect::<Result<_, _>>()?,
        _ => {
            entry.sha256 = Some(
                atomos_hexadecimal::decode(value)
                    .ok()
                    .ok_or_else(|| refused("a digest is not 64 lower-case hexadecimal digits"))?,
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_elf::dlopen::Priority;
    use atomos_graph::{Relation, Strength};

    use super::{Attributes, Builder, Composition, Error, FileKind, Malformed};
    use crate::node::Node;
    use crate::reason::{Derivation, Field, Reason};

    fn node(text: &str) -> Node {
        Node::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn reason(derivation: Derivation, evidence: &str) -> Reason {
        Reason {
            derivation,
            evidence: evidence.to_owned(),
        }
    }

    const HARD: Relation = Relation::Requires(Strength::Hard);
    const RESOURCE: &str = "component:resource:file:path:/etc/unbound/unbound.conf";
    const CONFFILE: &str = "file:system:/etc/unbound/unbound.conf";
    const LIBC: &str = "file:system:/usr/lib/x86_64-linux-gnu/libc.so.6";
    const UNBOUND: &str = "file:system:/usr/sbin/unbound";
    const LIBX: &str = "file:system:/usr/lib/libx.so";
    const SYSCTL: &str = "component:resource:sysctl:sysctl:vm.swappiness";

    /// A small system: Debian's base needs the C library, the unbound
    /// module needs the networks module, its package, and a resource that
    /// writes the package's configuration file over it.
    #[expect(
        clippy::too_many_lines,
        reason = "the sample written out whole, every node and edge of it"
    )]
    fn sample() -> Builder {
        let mut builder = Builder::new();
        for text in [
            "artefact:system",
            "intent:base",
            "intent:module:networks",
            "intent:module:unbound",
            "component:debian:libc6_2.41-12_amd64",
            "component:debian:unbound_1.22.0-2_amd64",
            RESOURCE,
            "object:path:/etc/unbound/unbound.conf",
            CONFFILE,
            LIBC,
            UNBOUND,
        ] {
            builder.node(node(text));
        }
        for text in [
            "interface:soname:libc.so.6",
            "interface:package:libc6",
            "interface:package:unbound",
        ] {
            builder.node(node(text));
        }
        let edges = [
            (
                "artefact:system",
                Relation::Contains,
                "intent:base",
                Derivation::Root,
                "",
            ),
            (
                "artefact:system",
                Relation::Contains,
                "intent:module:unbound",
                Derivation::Root,
                "",
            ),
            (
                "intent:base",
                HARD,
                "interface:package:libc6",
                Derivation::Root,
                "",
            ),
            (
                "intent:module:unbound",
                HARD,
                "intent:module:networks",
                Derivation::Module,
                "",
            ),
            (
                "intent:module:unbound",
                HARD,
                RESOURCE,
                Derivation::Root,
                "",
            ),
            (
                "intent:module:unbound",
                HARD,
                "interface:package:unbound",
                Derivation::Root,
                "",
            ),
            (
                "component:debian:libc6_2.41-12_amd64",
                Relation::Contains,
                LIBC,
                Derivation::Listed,
                "",
            ),
            (
                "component:debian:unbound_1.22.0-2_amd64",
                HARD,
                "interface:package:libc6",
                Derivation::Field(Field::Depends),
                "libc6 (>= 2.38)",
            ),
            (
                "component:debian:unbound_1.22.0-2_amd64",
                Relation::Contains,
                CONFFILE,
                Derivation::Listed,
                "",
            ),
            (
                "component:debian:unbound_1.22.0-2_amd64",
                Relation::Contains,
                UNBOUND,
                Derivation::Listed,
                "",
            ),
            (
                RESOURCE,
                Relation::Contains,
                "object:path:/etc/unbound/unbound.conf",
                Derivation::Realised,
                "",
            ),
            (
                "interface:soname:libc.so.6",
                Relation::HasMember,
                "component:debian:libc6_2.41-12_amd64",
                Derivation::Contents,
                "",
            ),
            (
                "interface:package:libc6",
                Relation::HasMember,
                "component:debian:libc6_2.41-12_amd64",
                Derivation::Field(Field::Package),
                "",
            ),
            (
                "interface:package:unbound",
                Relation::HasMember,
                "component:debian:unbound_1.22.0-2_amd64",
                Derivation::Field(Field::Package),
                "",
            ),
            (
                UNBOUND,
                HARD,
                "interface:soname:libc.so.6",
                Derivation::Needed,
                "",
            ),
        ];
        // Handed over last edge first: the record does not depend on it.
        for (from, relation, to, derivation, evidence) in edges.into_iter().rev() {
            builder.edge(node(from), relation, node(to), reason(derivation, evidence));
        }
        builder
            .attributes(
                node(RESOURCE),
                Attributes {
                    provenance: vec![
                        node("intent:module:networks"),
                        node("intent:module:unbound"),
                    ],
                    ..Attributes::default()
                },
            )
            .attributes(
                node(CONFFILE),
                Attributes {
                    kind: Some(FileKind::Data),
                    writer: Some(node(RESOURCE)),
                    ..Attributes::default()
                },
            )
            .attributes(
                node(LIBC),
                Attributes {
                    kind: Some(FileKind::SharedObject),
                    sha256: Some([0xa5; 32]),
                    ..Attributes::default()
                },
            )
            .attributes(
                node(UNBOUND),
                Attributes {
                    kind: Some(FileKind::Executable),
                    ..Attributes::default()
                },
            )
            .attributes(node("intent:base"), Attributes::default());
        builder
    }

    fn built(builder: Builder) -> Composition {
        builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The sample's graph in atomos-graph's canonical form, written out by
    /// hand from the two forms' documentation: the oracle.
    const GRAPH: &str = "atomos-graph\n\
        nodes 14\n\
        0\tartefact:system\n\
        0\tintent:base\n\
        0\tintent:module:networks\n\
        0\tintent:module:unbound\n\
        0\tcomponent:debian:libc6_2.41-12_amd64\n\
        0\tcomponent:debian:unbound_1.22.0-2_amd64\n\
        0\tcomponent:resource:file:path:/etc/unbound/unbound.conf\n\
        1\tinterface:soname:libc.so.6\n\
        1\tinterface:package:libc6\n\
        1\tinterface:package:unbound\n\
        0\tobject:path:/etc/unbound/unbound.conf\n\
        0\tfile:system:/etc/unbound/unbound.conf\n\
        0\tfile:system:/usr/lib/x86_64-linux-gnu/libc.so.6\n\
        0\tfile:system:/usr/sbin/unbound\n\
        reasons 8\n\
        package\n\
        depends: libc6 (>= 2.38)\n\
        contents\n\
        listed\n\
        realised\n\
        root\n\
        module\n\
        needed\n\
        edges 15\n\
        0\tcontains\t1\t5\n\
        0\tcontains\t3\t5\n\
        1\trequires\t8\t5\n\
        3\trequires\t2\t6\n\
        3\trequires\t6\t5\n\
        3\trequires\t9\t5\n\
        4\tcontains\t12\t3\n\
        5\trequires\t8\t1\n\
        5\tcontains\t11\t3\n\
        5\tcontains\t13\t3\n\
        6\tcontains\t10\t4\n\
        7\thas-member\t4\t2\n\
        8\thas-member\t4\t0\n\
        9\thas-member\t5\t0\n\
        13\trequires\t7\t7\n";

    /// The sample's attributes, by the record's documentation.
    const ATTRIBUTES: &str = "attributes 6\n\
        6\tprovenance\t2 3\n\
        11\tkind\tdata\n\
        11\twriter\t6\n\
        12\tkind\tshared-object\n\
        12\tsha256\ta5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5\n\
        13\tkind\texecutable\n";

    fn record() -> String {
        format!(
            "atomos-composition\ngraph {}\n{GRAPH}{ATTRIBUTES}",
            GRAPH.len()
        )
    }

    #[test]
    fn a_composition_is_written_in_the_form_its_documentation_gives() {
        assert_eq!(built(sample()).canonical(), record());
    }

    #[test]
    fn the_record_reads_back_as_the_same_composition_and_bytes() {
        let read = Composition::read(&record())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read.canonical(), record());
        let conffile = read.attributes(&node(CONFFILE)).expect("its attributes");
        assert_eq!(conffile.writer, Some(node(RESOURCE)));
        assert_eq!(conffile.kind, Some(FileKind::Data));
        assert_eq!(read.attributes(&node("intent:base")), None);
        assert_eq!(read.graph().len(), 14);
    }

    #[test]
    fn a_file_s_owner_and_its_writer_are_two_facts() {
        let composition = built(sample());
        let owner = node("component:debian:unbound_1.22.0-2_amd64");
        assert_eq!(composition.owner(&node(CONFFILE)), Some(&owner));
        assert_eq!(
            composition
                .attributes(&node(CONFFILE))
                .and_then(|attributes| attributes.writer.as_ref()),
            Some(&node(RESOURCE))
        );
        assert_eq!(
            composition.owner(&node(LIBC)),
            Some(&node("component:debian:libc6_2.41-12_amd64"))
        );
        assert_eq!(composition.owner(&node("file:system:/nowhere")), None);
        assert_eq!(composition.owner(&node("artefact:system")), None);
    }

    #[test]
    fn the_digest_is_the_sha256_of_the_record() {
        // Oracle: sha256sum(1) over the record's text, computed apart.
        assert_eq!(
            atomos_hexadecimal::encode(built(sample()).digest()),
            "fe9e5ae60d532df8ee875509a3ee4a388f253dcce399f33948ec60894e6f4eaf"
        );
    }

    #[test]
    fn the_file_kinds_have_their_words() {
        let words: Vec<&str> = FileKind::EVERY.into_iter().map(FileKind::word).collect();
        assert_eq!(
            words,
            [
                "directory",
                "symbolic-link",
                "executable",
                "shared-object",
                "script",
                "data"
            ]
        );
    }

    /// The refusal of a builder, said whole.
    fn refusal(builder: Builder) -> String {
        match builder.build() {
            Ok(composition) => panic!("built: {}", composition.canonical()),
            Err(error) => atomos_error::said(&error),
        }
    }

    /// One breaker for each thing a record holds by construction.
    #[test]
    fn a_composition_that_breaks_the_vocabulary_is_refused_naming_what() {
        let mut builder = sample();
        builder.edge(
            node(UNBOUND),
            HARD,
            node("intent:base"),
            reason(Derivation::Needed, ""),
        );
        assert_eq!(
            refusal(builder),
            "\"file:system:/usr/sbin/unbound requires intent:base\" is no edge needed draws"
        );

        // The same edge drawn for an earlier reason keeps that one, but
        // every reason handed over is held to the grammar: an undeclared
        // load needs its cause, beside a declared one too.
        let mut builder = sample();
        builder.edge(
            node(UNBOUND),
            HARD,
            node("interface:soname:libc.so.6"),
            reason(Derivation::Undeclared, ""),
        );
        assert_eq!(
            refusal(builder),
            "\"file:system:/usr/sbin/unbound requires interface:soname:libc.so.6\" says no \
             evidence, which undeclared needs"
        );
        let mut builder = sample();
        builder.node(node("file:system:/usr/lib/x.so")).edge(
            node("file:system:/usr/lib/x.so"),
            HARD,
            node("interface:soname:libc.so.6"),
            reason(Derivation::Undeclared, ""),
        );
        builder.edge(
            node("component:debian:libc6_2.41-12_amd64"),
            Relation::Contains,
            node("file:system:/usr/lib/x.so"),
            reason(Derivation::Listed, ""),
        );
        assert_eq!(
            refusal(builder),
            "\"file:system:/usr/lib/x.so requires interface:soname:libc.so.6\" says no evidence, \
             which undeclared needs"
        );

        let mut builder = sample();
        builder.node(node("file:system:/orphan"));
        assert_eq!(
            refusal(builder),
            "file:system:/orphan has no owner: no component contains it"
        );

        let mut builder = sample();
        builder.edge(
            node("component:debian:libc6_2.41-12_amd64"),
            Relation::Contains,
            node(UNBOUND),
            reason(Derivation::Listed, ""),
        );
        assert_eq!(
            refusal(builder),
            "file:system:/usr/sbin/unbound has two owners, component:debian:libc6_2.41-12_amd64 \
             and component:debian:unbound_1.22.0-2_amd64"
        );

        let mut builder = sample();
        builder.node(node("object:sysctl:vm.swappiness"));
        assert_eq!(
            refusal(builder),
            "object:sysctl:vm.swappiness is claimed by no resource"
        );

        let mut builder = sample();
        let other = "component:resource:link:path:/etc/unbound/unbound.conf";
        builder.node(node(other)).edge(
            node(other),
            Relation::Contains,
            node("object:path:/etc/unbound/unbound.conf"),
            reason(Derivation::Realised, ""),
        );
        assert_eq!(
            refusal(builder),
            "object:path:/etc/unbound/unbound.conf is claimed by two resources, \
             component:resource:file:path:/etc/unbound/unbound.conf and \
             component:resource:link:path:/etc/unbound/unbound.conf"
        );

        let mut builder = sample();
        builder.edge(
            node("intent:base"),
            HARD,
            node("interface:soname:libz.so.1"),
            reason(Derivation::Root, ""),
        );
        assert_eq!(
            refusal(builder),
            "the composition's graph cannot be made: the edge \"intent:base requires \
             interface:soname:libz.so.1\" names interface:soname:libz.so.1, which is no node of \
             the graph"
        );
    }

    #[test]
    fn a_node_whose_text_is_not_its_own_is_refused() {
        let mut builder = Builder::new();
        builder.node(Node::Intent(crate::node::Intent::Module(
            "a\u{7}".to_owned(),
        )));
        assert_eq!(
            refusal(builder),
            "the node Intent(Module(\"a\\u{7}\")) has no text of its own: \"intent:module:a\u{7}\" \
             is no node of the composition: a name is empty or holds a control character"
        );
        let mut builder = Builder::new();
        builder.node(Node::Interface(crate::node::Interface::Feature(
            crate::node::Feature {
                owner: "a:b".to_owned(),
                name: "c".to_owned(),
            },
        )));
        assert_eq!(
            refusal(builder),
            "the node Interface(Feature(Feature { owner: \"a:b\", name: \"c\" })) is written \
             \"interface:feature:a:b:c\", which reads back as Interface(Feature(Feature { owner: \
             \"a\", name: \"b:c\" }))"
        );
    }

    /// One breaker for each attribute a node cannot have.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a table of every refusal, read best whole"
    )]
    fn an_attribute_out_of_place_is_refused() {
        let cases: [(&str, Attributes, &str); 9] = [
            (
                "file:system:/nowhere",
                Attributes {
                    kind: Some(FileKind::Data),
                    ..Attributes::default()
                },
                "file:system:/nowhere has attributes, but is no node of the composition",
            ),
            (
                "intent:base",
                Attributes {
                    kind: Some(FileKind::Data),
                    ..Attributes::default()
                },
                "intent:base cannot have the attribute kind",
            ),
            (
                "intent:base",
                Attributes {
                    writer: Some(node(RESOURCE)),
                    ..Attributes::default()
                },
                "intent:base cannot have the attribute writer",
            ),
            (
                LIBX,
                Attributes {
                    writer: Some(node("component:debian:unbound_1.22.0-2_amd64")),
                    ..Attributes::default()
                },
                "component:debian:unbound_1.22.0-2_amd64 cannot be the writer of \
                 file:system:/usr/lib/libx.so: a writer is a resource that claims the file's \
                 path and decides it over a package's",
            ),
            (
                LIBX,
                Attributes {
                    writer: Some(node("component:resource:file:path:/nowhere")),
                    ..Attributes::default()
                },
                "component:resource:file:path:/nowhere cannot be the writer of \
                 file:system:/usr/lib/libx.so: a writer is a resource that claims the file's \
                 path and decides it over a package's",
            ),
            (
                "intent:base",
                Attributes {
                    provenance: vec![node("intent:module:unbound")],
                    ..Attributes::default()
                },
                "intent:base cannot have the attribute provenance",
            ),
            (
                SYSCTL,
                Attributes {
                    provenance: vec![node("intent:base")],
                    ..Attributes::default()
                },
                "the provenance of component:resource:sysctl:sysctl:vm.swappiness names \
                 intent:base, which is no module instance of the composition",
            ),
            (
                SYSCTL,
                Attributes {
                    provenance: vec![node("intent:module:kea")],
                    ..Attributes::default()
                },
                "the provenance of component:resource:sysctl:sysctl:vm.swappiness names \
                 intent:module:kea, which is no module instance of the composition",
            ),
            (
                "intent:base",
                Attributes {
                    sha256: Some([0; 32]),
                    ..Attributes::default()
                },
                "intent:base cannot have the attribute sha256",
            ),
        ];
        for (subject, attributes, said) in cases {
            let mut builder = sample();
            builder
                .node(node(LIBX))
                .edge(
                    node("component:debian:libc6_2.41-12_amd64"),
                    Relation::Contains,
                    node(LIBX),
                    reason(Derivation::Listed, ""),
                )
                .node(node(SYSCTL))
                .node(node("object:sysctl:vm.swappiness"))
                .edge(
                    node(SYSCTL),
                    Relation::Contains,
                    node("object:sysctl:vm.swappiness"),
                    reason(Derivation::Realised, ""),
                )
                .attributes(node(subject), attributes);
            assert_eq!(refusal(builder), said);
        }
    }

    #[test]
    fn a_resource_that_owns_a_file_cannot_also_be_its_writer() {
        let mut builder = sample();
        let file = "file:system:/etc/unbound/local.conf";
        builder
            .node(node(file))
            .edge(
                node(RESOURCE),
                Relation::Contains,
                node(file),
                reason(Derivation::Realised, ""),
            )
            .attributes(
                node(file),
                Attributes {
                    writer: Some(node(RESOURCE)),
                    ..Attributes::default()
                },
            );
        assert_eq!(
            refusal(builder),
            "component:resource:file:path:/etc/unbound/unbound.conf cannot be the writer of \
             file:system:/etc/unbound/local.conf: a writer is a resource that claims the \
             file's path and decides it over a package's"
        );
    }

    /// The refusal of a record's text, said whole.
    fn unread(text: &str) -> String {
        match Composition::read(text) {
            Ok(composition) => panic!("read: {}", composition.canonical()),
            Err(error) => atomos_error::said(&error),
        }
    }

    /// One breaker for each way a record's text stops being one.
    #[test]
    fn every_departure_from_the_record_s_form_is_refused_at_its_line() {
        let record = record();
        let length = GRAPH.len();
        let cases: Vec<(String, String)> = vec![
            (String::new(), "line 1 of the record: \"atomos-composition\" was expected".to_owned()),
            (
                record.replace("atomos-composition\n", "atomos-compositions\n"),
                "line 1 of the record: \"atomos-composition\" was expected".to_owned(),
            ),
            (
                record.replace(&format!("graph {length}"), &format!("graph 0{length}")),
                "line 2 of the record: \"graph <bytes>\" in decimal without a leading zero was expected"
                    .to_owned(),
            ),
            (
                record.replace(&format!("graph {length}"), "graph"),
                "line 2 of the record: \"graph <bytes>\" in decimal without a leading zero was expected"
                    .to_owned(),
            ),
            (
                record.replace(&format!("graph {length}"), &format!("graph {}", length + 9999)),
                "line 3 of the record: the graph's section, as long as its line says was expected"
                    .to_owned(),
            ),
            (
                record.replace(&format!("graph {length}"), &format!("graph {}", length - 1)),
                "the record's graph, whose first line is the record's third, cannot be read: line 41: the \
                 text ends before its last line feed"
                    .to_owned(),
            ),
            (
                record.replace("attributes 6", "attributes six"),
                "line 44 of the record: \"attributes <count>\" in decimal without a leading zero was \
                 expected"
                    .to_owned(),
            ),
            (
                record.replace("attributes 6", "attributes 7"),
                "line 51 of the record: an attribute line where the count says there is one was \
                 expected"
                    .to_owned(),
            ),
            (
                format!("{record}13\tkind\tdata\n"),
                "line 51 of the record: the end of the record after its attributes was expected"
                    .to_owned(),
            ),
            (
                record.trim_end_matches('\n').to_owned(),
                "line 50 of the record: the line has no line feed".to_owned(),
            ),
            (
                record.replace("13\tkind\texecutable", "13\tkind"),
                "line 50 of the record: the line is not <node>\\t<attribute>\\t<value>".to_owned(),
            ),
            (
                record.replace("13\tkind\texecutable", "14\tkind\texecutable"),
                "line 50 of the record: the node is no rank of the graph".to_owned(),
            ),
            (
                record.replace("13\tkind\texecutable", "13\tsize\t1"),
                "line 50 of the record: no attribute is so named".to_owned(),
            ),
            (
                record.replace("11\tkind\tdata\n11\twriter\t6", "11\twriter\t6\n11\tkind\tdata"),
                "line 47 of the record: the attribute is not after the one before it".to_owned(),
            ),
            (
                record.replace("13\tkind\texecutable", "13\tkind\tbinary"),
                "line 50 of the record: no kind of file is so named".to_owned(),
            ),
            (
                record.replace("11\twriter\t6", "11\twriter\t99"),
                "line 47 of the record: a value is no rank of the graph".to_owned(),
            ),
            (
                record.replace("6\tprovenance\t2 3", "6\tprovenance\t2  3"),
                "line 45 of the record: a value is no rank of the graph".to_owned(),
            ),
            (
                record.replace("sha256\ta5a5", "sha256\tA5a5"),
                "line 49 of the record: a digest is not 64 lower-case hexadecimal digits".to_owned(),
            ),
            (
                record.replace("sha256\ta5a5", "sha256\ta5"),
                "line 49 of the record: a digest is not 64 lower-case hexadecimal digits".to_owned(),
            ),
        ];
        for (text, said) in cases {
            assert_eq!(unread(&text), said, "for {text:?}");
        }
        let error = Composition::read("").expect_err("nothing");
        assert!(matches!(error, Malformed::Name));
    }

    /// A record whose form holds but whose composition does not: the
    /// writer of a package's file moved to a resource that does not say
    /// `replaces` is refused as the builder refuses it (decision 0275
    /// point 5 (b)).
    #[test]
    fn a_record_of_a_form_that_holds_and_a_composition_that_does_not_is_refused() {
        assert_eq!(
            unread(&record().replace("11\twriter\t6", "11\twriter\t5")),
            "the record holds no sound composition: \
             component:resource:file:path:/etc/unbound/unbound.conf writes \
             file:system:/etc/unbound/unbound.conf, which \
             component:debian:unbound_1.22.0-2_amd64 ships: a resource takes the place of a \
             package's file only where it says `replaces`, and is then its writer beside the \
             package, its owner (decision 0275 point 5 (b))"
        );
    }

    /// The same sample with libc's soname met by two packages: what a
    /// group of two needs can be said in the text.
    fn two_providers() -> String {
        let mut builder = sample();
        builder.edge(
            node("interface:soname:libc.so.6"),
            Relation::HasMember,
            node("component:debian:unbound_1.22.0-2_amd64"),
            reason(Derivation::Contents, ""),
        );
        built(builder).canonical()
    }

    #[test]
    fn claims_writers_groups_and_attributes_are_tied_by_construction() {
        let mut builder = sample();
        builder.attributes(
            node(UNBOUND),
            Attributes {
                kind: Some(FileKind::Executable),
                ..Attributes::default()
            },
        );
        assert!(
            builder.build().is_ok(),
            "the same attributes twice are given once"
        );
        let mut builder = sample();
        builder.attributes(
            node(UNBOUND),
            Attributes {
                kind: Some(FileKind::Script),
                ..Attributes::default()
            },
        );
        assert_eq!(
            refusal(builder),
            "file:system:/usr/sbin/unbound is given one attribute twice, with two different values"
        );

        let mut builder = sample();
        builder.node(node("component:resource:sysctl:sysctl:vm.swappiness"));
        assert_eq!(
            refusal(builder),
            "component:resource:sysctl:sysctl:vm.swappiness does not claim the object it is \
             identified by"
        );

        let mut builder = sample();
        let resource = "component:resource:file:path:/usr/sbin/unbound";
        builder
            .node(node(resource))
            .node(node("object:path:/usr/sbin/unbound"))
            .edge(
                node(resource),
                Relation::Contains,
                node("object:path:/usr/sbin/unbound"),
                reason(Derivation::Realised, ""),
            );
        assert_eq!(
            refusal(builder),
            "component:resource:file:path:/usr/sbin/unbound writes file:system:/usr/sbin/unbound, \
             which component:debian:unbound_1.22.0-2_amd64 ships: a resource takes the place of a \
             package's file only where it says `replaces`, and is then its writer beside the \
             package, its owner (decision 0275 point 5 (b))"
        );

        // A build product's file, which no resource writes over.
        let mut builder = sample();
        let resource = "component:resource:file:path:/etc/ld.so.cache";
        builder
            .node(node(resource))
            .node(node("object:path:/etc/ld.so.cache"))
            .node(node("component:product:ldconfig"))
            .node(node("file:system:/etc/ld.so.cache"))
            .edge(
                node("component:product:ldconfig"),
                Relation::Contains,
                node("file:system:/etc/ld.so.cache"),
                reason(Derivation::Product, ""),
            )
            .edge(
                node(resource),
                Relation::Contains,
                node("object:path:/etc/ld.so.cache"),
                reason(Derivation::Realised, ""),
            );
        assert_eq!(
            refusal(builder),
            "component:resource:file:path:/etc/ld.so.cache claims object:path:/etc/ld.so.cache, \
             but neither ships nor writes file:system:/etc/ld.so.cache"
        );

        let text = two_providers().replacen(
            "1\tinterface:soname:libc.so.6",
            "2\tinterface:soname:libc.so.6",
            1,
        );
        assert_eq!(
            unread(&text),
            "the record holds no sound composition: interface:soname:libc.so.6 is no interface met \
             by one of its members, but is held as a group of 2"
        );
    }

    #[test]
    fn a_writer_must_claim_the_path_it_writes() {
        let mut builder = Builder::new();
        let resource = "component:resource:file:path:/etc/other";
        let file = "file:system:/etc/x";
        builder
            .node(node("component:debian:base-files_13.8_amd64"))
            .node(node(file))
            .node(node(resource))
            .node(node("object:path:/etc/other"))
            .edge(
                node("component:debian:base-files_13.8_amd64"),
                Relation::Contains,
                node(file),
                reason(Derivation::Listed, ""),
            )
            .edge(
                node(resource),
                Relation::Contains,
                node("object:path:/etc/other"),
                reason(Derivation::Realised, ""),
            )
            .attributes(
                node(file),
                Attributes {
                    writer: Some(node(resource)),
                    ..Attributes::default()
                },
            );
        assert_eq!(
            refusal(builder),
            "component:resource:file:path:/etc/other cannot be the writer of file:system:/etc/x: a \
             writer is a resource that claims the file's path and decides it over a package's"
        );
    }

    #[test]
    fn every_reason_handed_over_is_held_to_the_grammar_whatever_its_order() {
        // A deriver's mistake beside a sound reason for the same edge:
        // `exec` draws a soname, which `needed` draws rightly and sorts
        // before, `contents` one it sorts after. Either is refused in
        // whichever order the two were handed over.
        let needed = (
            node(UNBOUND),
            HARD,
            node("interface:soname:libc.so.6"),
            reason(Derivation::Needed, ""),
        );
        for wrong in [Derivation::Exec, Derivation::Contents] {
            let wrong = (
                node(UNBOUND),
                HARD,
                node("interface:soname:libc.so.6"),
                reason(wrong, ""),
            );
            let said = format!(
                "\"file:system:/usr/sbin/unbound requires interface:soname:libc.so.6\" is no edge \
                 {} draws",
                wrong.3.derivation.word()
            );
            for edges in [
                [needed.clone(), wrong.clone()],
                [wrong.clone(), needed.clone()],
            ] {
                let mut builder = sample();
                for (from, relation, to, reason) in edges {
                    builder.edge(from, relation, to, reason);
                }
                assert_eq!(refusal(builder), said);
            }
        }
        // Two sound reasons for one edge keep the first, in either order.
        for derivations in [
            [Derivation::Needed, Derivation::Note(Priority::Required)],
            [Derivation::Note(Priority::Required), Derivation::Needed],
        ] {
            let mut builder = sample();
            for derivation in derivations {
                builder.edge(
                    node(UNBOUND),
                    HARD,
                    node("interface:soname:libc.so.6"),
                    reason(derivation, ""),
                );
            }
            let composition = built(builder);
            let graph = composition.graph();
            let at = graph
                .node(&node(UNBOUND))
                .unwrap_or_else(|| panic!("no unbound"));
            let kept: Vec<Derivation> = graph
                .dependencies(at)
                .map(|step| step.reason.derivation)
                .collect();
            assert_eq!(kept, [Derivation::Needed]);
        }
    }

    #[test]
    fn a_writer_decides_only_over_a_package_s_file() {
        // A build product's file, and a resource's, have no package's
        // content for a writer to decide over (decision 0275 point 5 (b)).
        for (owner, derivation) in [
            ("component:product:ldconfig", Derivation::Product),
            (
                "component:resource:file:path:/etc/ld.so.conf",
                Derivation::Realised,
            ),
        ] {
            let mut builder = sample();
            let resource = "component:resource:file:path:/etc/ld.so.cache";
            let file = "file:system:/etc/ld.so.cache";
            builder
                .node(node(owner))
                .node(node(file))
                .node(node(resource))
                .node(node("object:path:/etc/ld.so.cache"))
                .edge(
                    node(owner),
                    Relation::Contains,
                    node(file),
                    reason(derivation, ""),
                )
                .edge(
                    node(resource),
                    Relation::Contains,
                    node("object:path:/etc/ld.so.cache"),
                    reason(Derivation::Realised, ""),
                )
                .attributes(
                    node(file),
                    Attributes {
                        writer: Some(node(resource)),
                        ..Attributes::default()
                    },
                );
            if derivation == Derivation::Realised {
                builder.node(node("object:path:/etc/ld.so.conf")).edge(
                    node(owner),
                    Relation::Contains,
                    node("object:path:/etc/ld.so.conf"),
                    reason(Derivation::Realised, ""),
                );
            }
            assert_eq!(
                refusal(builder),
                "component:resource:file:path:/etc/ld.so.cache cannot be the writer of \
                 file:system:/etc/ld.so.cache: a writer is a resource that claims the file's \
                 path and decides it over a package's",
                "owned by {owner}"
            );
        }
        // Over atomos's own package's file, as over Debian's, it may.
        let mut builder = sample();
        let local = "component:local:atomos-init@1";
        let resource = "component:resource:file:path:/etc/atomos/init.conf";
        let file = "file:system:/etc/atomos/init.conf";
        builder
            .node(node(local))
            .node(node(file))
            .node(node(resource))
            .node(node("object:path:/etc/atomos/init.conf"))
            .edge(
                node(local),
                Relation::Contains,
                node(file),
                reason(Derivation::Listed, ""),
            )
            .edge(
                node(resource),
                Relation::Contains,
                node("object:path:/etc/atomos/init.conf"),
                reason(Derivation::Realised, ""),
            )
            .attributes(
                node(file),
                Attributes {
                    writer: Some(node(resource)),
                    ..Attributes::default()
                },
            );
        assert_eq!(built(builder).owner(&node(file)), Some(&node(local)));
    }

    #[test]
    fn a_feature_and_a_product_are_met_by_their_members_and_a_need_may_go_unmet() {
        // A feature is met by one of its note's sonames (UAPI.12), a path by
        // a build product, and an interface no provider meets is a plain
        // node the checks of every artefact report.
        let mut builder = sample();
        let tpm = "interface:feature:systemd:tpm2";
        let product = "component:product:update-ca-certificates";
        let bundle = "file:system:/etc/ssl/certs/ca-certificates.crt";
        let path = "interface:path:/etc/ssl/certs/ca-certificates.crt";
        for text in [
            tpm,
            "interface:soname:libtss2-esys.so.0",
            product,
            bundle,
            path,
        ] {
            builder.node(node(text));
        }
        builder
            .edge(
                node(UNBOUND),
                Relation::Requires(Strength::Soft),
                node(tpm),
                reason(Derivation::Note(Priority::Recommended), ""),
            )
            .edge(
                node(tpm),
                Relation::HasMember,
                node("interface:soname:libc.so.6"),
                reason(Derivation::Note(Priority::Recommended), ""),
            )
            .edge(
                node(tpm),
                Relation::HasMember,
                node("interface:soname:libtss2-esys.so.0"),
                reason(Derivation::Note(Priority::Recommended), ""),
            )
            .edge(
                node(product),
                Relation::Contains,
                node(bundle),
                reason(Derivation::Product, ""),
            )
            .edge(
                node(path),
                Relation::HasMember,
                node(product),
                reason(Derivation::Product, ""),
            );
        let composition = built(builder);
        let graph = composition.graph();
        let at = |text: &str| graph.node(&node(text)).expect("a node of the graph");
        assert_eq!(graph.needed(at(tpm)), Some(1));
        assert_eq!(graph.needed(at(path)), Some(1));
        assert_eq!(graph.needed(at("interface:soname:libtss2-esys.so.0")), None);
        assert_eq!(composition.owner(&node(bundle)), Some(&node(product)));
        assert_eq!(composition.owner(&node(tpm)), None);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "every refusal written out once, with its rule"
    )]
    fn every_refusal_names_the_rule_it_holds_and_its_class() {
        let text = || String::from("x");
        let cause = Node::read("x").expect_err("no node");
        let graph = {
            let mut builder = Builder::new();
            builder.edge(
                node("intent:base"),
                HARD,
                node("intent:kernel"),
                reason(Derivation::Module, ""),
            );
            builder.build().map(|_| ()).expect_err("no node given")
        };
        let cases = [
            (Error::Unowned { file: text() }, "C-COMPOSITION-1"),
            (
                Error::Owners {
                    file: text(),
                    first: text(),
                    second: text(),
                },
                "C-COMPOSITION-1",
            ),
            (graph, "C-COMPOSITION-7"),
            (
                Error::Inadmissible {
                    from: text(),
                    relation: Relation::Uses,
                    to: text(),
                    derivation: "x",
                },
                "C-COMPOSITION-7",
            ),
            (
                Error::Evidence {
                    from: text(),
                    relation: Relation::Uses,
                    to: text(),
                    derivation: "x",
                },
                "C-COMPOSITION-7",
            ),
            (
                Error::Group {
                    node: text(),
                    needed: 2,
                },
                "C-COMPOSITION-7",
            ),
            (Error::Unclaimed { object: text() }, "C-COMPOSITION-8"),
            (
                Error::Claims {
                    object: text(),
                    first: text(),
                    second: text(),
                },
                "C-COMPOSITION-8",
            ),
            (Error::Identity { resource: text() }, "C-COMPOSITION-8"),
            (
                Error::Claimant {
                    resource: text(),
                    object: text(),
                    file: text(),
                },
                "C-COMPOSITION-8",
            ),
            (
                Error::Made {
                    resource: text(),
                    object: text(),
                    maker: text(),
                },
                "C-COMPOSITION-8",
            ),
            (Error::Attributes { node: text() }, "C-COMPOSITION-9"),
            (
                Error::Attribute {
                    node: text(),
                    attribute: "kind",
                },
                "C-COMPOSITION-9",
            ),
            (Error::Absent { node: text() }, "C-COMPOSITION-9"),
            (
                Error::Writer {
                    file: text(),
                    writer: text(),
                },
                "C-COMPOSITION-9",
            ),
            (
                Error::Provenance {
                    resource: text(),
                    instance: text(),
                },
                "C-COMPOSITION-9",
            ),
            (
                Error::Spelling {
                    node: text(),
                    text: text(),
                    read: text(),
                },
                "C-COMPOSITION-10",
            ),
            (
                Error::Unspelled {
                    node: text(),
                    cause,
                },
                "C-COMPOSITION-10",
            ),
        ];
        for (error, rule) in cases {
            // Every refusal of the record is of class C, construction
            // (decision 0264's table of checks).
            assert_eq!(
                (error.rule(), error.class()),
                (rule, "C"),
                "{}",
                atomos_error::said(&error)
            );
        }
    }
}
