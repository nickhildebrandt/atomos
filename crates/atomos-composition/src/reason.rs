// SPDX-License-Identifier: Apache-2.0

//! Why an edge of the composition is drawn: its derivation -- which source
//! said it -- and the evidence, and the grammar that says which edges each
//! derivation may draw (decision 0264's table of edges).

use std::fmt;

use atomos_graph::{Relation, Strength};
use atomos_objects::Namespace;

use crate::node::{Component, Node};

/// Why an edge is drawn: what derived it, and the evidence.
///
/// Reasons order by their derivation first, in the order of
/// [`Derivation`]'s variants: an edge two sources draw keeps the first
/// reason in that order (decision 0159), so a relation Debian declares is
/// kept over the same edge an ELF reader observed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Reason {
    /// The source that drew the edge.
    pub derivation: Derivation,
    /// What it read: a field's text, a file's path, the cause of an
    /// undeclared load. Empty where the derivation says all.
    pub evidence: String,
}

/// The source of an edge: one deriver each (decision 0264, its table of
/// edges and where each comes from).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Derivation {
    /// A field of Debian's signed index: a package's relations, what it
    /// provides, its name, its `Gstreamer-*` elements.
    Field(Field),
    /// Debian's Contents index: which package ships a path.
    Contents,
    /// An owner's own list of what it ships: dpkg's, a local package's.
    Listed,
    /// The accounts and groups a base or a package makes: by decision
    /// 0026's tables, base-passwd's and those packages create when they
    /// are installed, each a member of its package's interface
    /// ([`crate::Accounts`]); or, for a base laid from the line's recipes,
    /// by the sysusers.d(5) files of the recipe that installs them
    /// (decision 0300 amending 0026), each a member of the recipe's own
    /// package, its evidence the file.
    Accounts,
    /// What a resource realises: its paths, the objects it claims, what it
    /// provides (decision 0275 point 5 (c)).
    Realised,
    /// What a build step makes.
    Product,
    /// A build product made by a package's trigger.
    Trigger,
    /// A program of atomos's own and a crate it is built from, by the one
    /// reading of the crate graph.
    Crate,
    /// An artefact nested in another.
    Nesting,
    /// An artefact's roots, and a root's own demands.
    Root,
    /// A module instance and one it needs (the registry).
    Module,
    /// A typed need, declared by a module or by a program of atomos's own.
    TypedNeed,
    /// An ELF file's `DT_NEEDED`.
    Needed,
    /// An ELF file's interpreter (`PT_INTERP`).
    Interpreter,
    /// A `.note.dlopen` entry at its priority, and a feature's sonames, of
    /// which one meets it.
    Note(Priority),
    /// A script's `#!`.
    Shebang,
    /// A unit's `Exec*` program.
    Exec,
    /// A plugin registry's entry, and the plugin that fills its slot.
    Registry,
    /// A kernel module's dependency (`modules.dep`).
    KernelDependency,
    /// A kernel module's soft dependency (`softdep`).
    Softdep,
    /// A kernel module's weak dependency (`weakdep`): one the kernel may
    /// ask for while the module binds a device. An observation: no order,
    /// no availability and no closure follows it, as modprobe loads none.
    Weakdep,
    /// A firmware file a kernel module may ask the kernel to load, as its
    /// `.modinfo` names it (`firmware`): a check of what consent selects,
    /// never a selection (Q-466). An observation, so that no closure can
    /// follow it to a package the consent leaves out.
    Firmware,
    /// A load no metadata declares, written once with its cause.
    Undeclared,
    /// A requirement observed in the artefact that the archive does not
    /// declare, whose target is present.
    Observed,
}

/// A relation field of Debian's index (Debian Policy 7.2, 7.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    /// `Package`: a package meets its own name.
    Package,
    /// `Pre-Depends`.
    PreDepends,
    /// `Depends`.
    Depends,
    /// `Recommends`: recorded, followed only by policy.
    Recommends,
    /// `Suggests`: recorded, followed only by policy.
    Suggests,
    /// `Provides`.
    Provides,
    /// `Gstreamer-Elements` and its siblings.
    Gstreamer,
}

/// A `.note.dlopen` entry's priority (UAPI.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// `required`.
    Required,
    /// `recommended`.
    Recommended,
    /// `suggested`.
    Suggested,
}

/// A node's kind, as the grammar reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Artefact,
    Intent,
    Debian,
    Local,
    Resource,
    Product,
    Crate,
    Interface(Namespace),
    Object,
    File,
}

impl Kind {
    /// The kind of a node.
    pub(crate) fn of(node: &Node) -> Self {
        match node {
            Node::Artefact(_) => Self::Artefact,
            Node::Intent(_) => Self::Intent,
            Node::Component(Component::Debian(_)) => Self::Debian,
            Node::Component(Component::Local(_)) => Self::Local,
            Node::Component(Component::Resource(_)) => Self::Resource,
            Node::Component(Component::Product(_)) => Self::Product,
            Node::Component(Component::Crate(_)) => Self::Crate,
            Node::Interface(interface) => Self::Interface(interface.namespace()),
            Node::Object(_) => Self::Object,
            Node::File(_) => Self::File,
        }
    }

    /// A package: Debian's or atomos's own.
    fn package(self) -> bool {
        matches!(self, Self::Debian | Self::Local)
    }
}

impl Derivation {
    /// Every derivation, once, in their order.
    pub const EVERY: [Self; 32] = [
        Self::Field(Field::Package),
        Self::Field(Field::PreDepends),
        Self::Field(Field::Depends),
        Self::Field(Field::Recommends),
        Self::Field(Field::Suggests),
        Self::Field(Field::Provides),
        Self::Field(Field::Gstreamer),
        Self::Contents,
        Self::Listed,
        Self::Accounts,
        Self::Realised,
        Self::Product,
        Self::Trigger,
        Self::Crate,
        Self::Nesting,
        Self::Root,
        Self::Module,
        Self::TypedNeed,
        Self::Needed,
        Self::Interpreter,
        Self::Note(Priority::Required),
        Self::Note(Priority::Recommended),
        Self::Note(Priority::Suggested),
        Self::Shebang,
        Self::Exec,
        Self::Registry,
        Self::KernelDependency,
        Self::Softdep,
        Self::Weakdep,
        Self::Firmware,
        Self::Undeclared,
        Self::Observed,
    ];

    /// The word a file writes the derivation with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Field(Field::Package) => "package",
            Self::Field(Field::PreDepends) => "pre-depends",
            Self::Field(Field::Depends) => "depends",
            Self::Field(Field::Recommends) => "recommends",
            Self::Field(Field::Suggests) => "suggests",
            Self::Field(Field::Provides) => "provides",
            Self::Field(Field::Gstreamer) => "gstreamer",
            Self::Contents => "contents",
            Self::Listed => "listed",
            Self::Accounts => "accounts",
            Self::Realised => "realised",
            Self::Product => "product",
            Self::Trigger => "trigger",
            Self::Crate => "crate",
            Self::Nesting => "nesting",
            Self::Root => "root",
            Self::Module => "module",
            Self::TypedNeed => "typed-need",
            Self::Needed => "needed",
            Self::Interpreter => "interpreter",
            Self::Note(Priority::Required) => "note-required",
            Self::Note(Priority::Recommended) => "note-recommended",
            Self::Note(Priority::Suggested) => "note-suggested",
            Self::Shebang => "shebang",
            Self::Exec => "exec",
            Self::Registry => "registry",
            Self::KernelDependency => "kernel-dependency",
            Self::Softdep => "softdep",
            Self::Weakdep => "weakdep",
            Self::Firmware => "firmware",
            Self::Undeclared => "undeclared",
            Self::Observed => "observed",
        }
    }

    /// Whether the edge is nothing without its evidence: a load no
    /// metadata declares says why, an observed one what was seen.
    #[must_use]
    pub fn needs_evidence(self) -> bool {
        matches!(self, Self::Undeclared | Self::Observed)
    }

    /// The grammar: whether the derivation may draw `from` *relation* `to`
    /// between nodes of these kinds.
    #[expect(
        clippy::too_many_lines,
        reason = "the grammar, one arm for each derivation, as decision 0264's table reads"
    )]
    pub(crate) fn admits(self, from: Kind, relation: Relation, to: Kind) -> bool {
        use atomos_objects::Namespace as N;

        use Kind::{Artefact, Crate, File, Intent, Interface, Local, Object, Product, Resource};
        let hard = Relation::Requires(Strength::Hard);
        let soft = Relation::Requires(Strength::Soft);
        let requires = relation == hard || relation == soft;
        let member = relation == Relation::HasMember;
        let contains = relation == Relation::Contains;
        let built = relation == Relation::BuiltFrom;
        match self {
            Self::Field(Field::Package | Field::Provides) => {
                member && from == Interface(N::Package) && to.package()
            }
            Self::Field(Field::PreDepends | Field::Depends) => {
                relation == hard && from.package() && to == Interface(N::Package)
            }
            Self::Field(Field::Recommends | Field::Suggests) => {
                relation == soft && from.package() && to == Interface(N::Package)
            }
            Self::Field(Field::Gstreamer) => member && from == Interface(N::Slot) && to.package(),
            Self::Contents => {
                member
                    && matches!(
                        from,
                        Interface(N::Path | N::Soname | N::Firmware | N::KernelModule)
                    )
                    && to == Kind::Debian
            }
            Self::Listed => {
                (contains && from.package() && to == File)
                    || (member
                        && matches!(
                            from,
                            Interface(
                                N::Path
                                    | N::Soname
                                    | N::Firmware
                                    | N::KernelModule
                                    | N::Unit
                                    | N::Dbus
                            )
                        )
                        && to.package())
            }
            Self::Accounts => {
                member
                    && matches!(from, Interface(N::Account | N::Group))
                    && matches!(to, Interface(N::Package) | Local)
            }
            Self::Realised => {
                (contains && from == Resource && matches!(to, File | Object))
                    || (member
                        && matches!(
                            from,
                            Interface(N::Path | N::Unit | N::Dbus | N::Account | N::Group)
                        )
                        && to == Resource)
            }
            Self::Product => {
                (contains && from == Product && to == File)
                    || (member && matches!(from, Interface(N::Path | N::Soname)) && to == Product)
            }
            Self::Trigger => built && from == Product && to.package(),
            Self::Crate => built && from == Local && to == Crate,
            Self::Nesting => contains && from == Artefact && to == Artefact,
            Self::Root => {
                (contains && from == Artefact && to == Intent)
                    || (relation == hard
                        && from == Intent
                        && (matches!(to, Interface(_) | Local | Resource | Product)))
            }
            Self::Module => requires && from == Intent && to == Intent,
            Self::TypedNeed => {
                requires
                    && matches!(from, Intent | Kind::Debian | Local | Resource | Product)
                    && matches!(to, Interface(_))
            }
            Self::Needed => relation == hard && from == File && to == Interface(N::Soname),
            Self::Interpreter | Self::Shebang | Self::Exec => {
                relation == hard && from == File && to == Interface(N::Path)
            }
            Self::Note(priority) => {
                let strength = if priority == Priority::Required {
                    hard
                } else {
                    soft
                };
                // A note's sonames are alternatives in order of preference
                // (UAPI.12): a feature of one note is met by one of them; a
                // feature of several notes requires each note's one soname
                // (decision 0264, amended 2026-12-24).
                (relation == strength
                    && from == File
                    && matches!(to, Interface(N::Soname | N::Feature)))
                    || ((member || relation == hard)
                        && from == Interface(N::Feature)
                        && to == Interface(N::Soname))
            }
            Self::Registry => {
                (requires && from == File && to == Interface(N::Slot))
                    || (member && from == Interface(N::Slot) && to.package())
            }
            Self::KernelDependency => {
                relation == hard && from == File && to == Interface(N::KernelModule)
            }
            Self::Softdep => relation == soft && from == File && to == Interface(N::KernelModule),
            Self::Weakdep => {
                relation == Relation::Observes && from == File && to == Interface(N::KernelModule)
            }
            Self::Firmware => {
                relation == Relation::Observes && from == File && to == Interface(N::Firmware)
            }
            Self::Undeclared => {
                requires && from == File && matches!(to, Interface(N::Soname | N::Path | N::Slot))
            }
            Self::Observed => relation == hard && from.package() && to == Interface(N::Package),
        }
    }
}

impl fmt::Display for Reason {
    /// `<derivation>` alone, or `<derivation>: <evidence>`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.derivation.word())?;
        if self.evidence.is_empty() {
            Ok(())
        } else {
            write!(formatter, ": {}", self.evidence)
        }
    }
}

/// Why a text is no reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("\"{text}\" is no reason: {why}")]
pub struct NoReason {
    /// The text.
    pub text: String,
    /// What is wrong with it.
    pub why: &'static str,
}

impl atomos_graph::Canonical for Reason {
    type Malformed = NoReason;

    fn canonical(&self) -> String {
        self.to_string()
    }

    fn read(text: &str) -> Result<Self, NoReason> {
        let (word, evidence) = match text.split_once(": ") {
            Some((word, evidence)) => (word, evidence),
            None => (text, ""),
        };
        let refused = |why| NoReason {
            text: text.to_owned(),
            why,
        };
        let derivation = Derivation::EVERY
            .into_iter()
            .find(|derivation| derivation.word() == word)
            .ok_or_else(|| refused("no derivation is so named"))?;
        if evidence.is_empty() && text.contains(": ") {
            return Err(refused("its evidence is empty"));
        }
        Ok(Self {
            derivation,
            evidence: evidence.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_graph::{Canonical, Relation, Strength};
    use atomos_objects::Namespace;

    use super::{Derivation, Field, Kind, NoReason, Priority, Reason};
    use crate::node::Node;

    /// Every kind of node the grammar tells apart.
    fn kinds() -> Vec<Kind> {
        let mut kinds = vec![
            Kind::Artefact,
            Kind::Intent,
            Kind::Debian,
            Kind::Local,
            Kind::Resource,
            Kind::Product,
            Kind::Crate,
            Kind::Object,
            Kind::File,
        ];
        kinds.extend(
            Namespace::EVERY
                .into_iter()
                .filter(|namespace| namespace.needed())
                .map(Kind::Interface),
        );
        kinds
    }

    /// The kinds a row of the specification names, by their words.
    fn named(words: &str) -> Vec<Kind> {
        words
            .split(' ')
            .map(|word| match word {
                "artefact" => Kind::Artefact,
                "intent" => Kind::Intent,
                "debian" => Kind::Debian,
                "local" => Kind::Local,
                "resource" => Kind::Resource,
                "product" => Kind::Product,
                "crate" => Kind::Crate,
                "object" => Kind::Object,
                "file" => Kind::File,
                namespace => Kind::Interface(
                    namespace
                        .parse()
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                ),
            })
            .collect()
    }

    /// Decision 0264's grammar of edges (its record's table "The grammar of
    /// edges", which 0275 point 5 (c) amends), written as data: each row a
    /// derivation, the kinds an edge may start at, its relations and the
    /// kinds it may end at. The oracle the grammar is held to, over every
    /// combination.
    const SPECIFICATION: [(&str, &str, &str, &str); 43] = [
        ("package", "package", "has-member", "debian local"),
        ("provides", "package", "has-member", "debian local"),
        ("pre-depends", "debian local", "requires", "package"),
        ("depends", "debian local", "requires", "package"),
        ("recommends", "debian local", "wants", "package"),
        ("suggests", "debian local", "wants", "package"),
        ("gstreamer", "slot", "has-member", "debian local"),
        (
            "contents",
            "path soname firmware kmod",
            "has-member",
            "debian",
        ),
        ("listed", "debian local", "contains", "file"),
        (
            "listed",
            "path soname firmware kmod unit dbus",
            "has-member",
            "debian local",
        ),
        ("accounts", "account group", "has-member", "package local"),
        ("realised", "resource", "contains", "file object"),
        (
            "realised",
            "path unit dbus account group",
            "has-member",
            "resource",
        ),
        ("product", "product", "contains", "file"),
        ("product", "path soname", "has-member", "product"),
        ("trigger", "product", "built-from", "debian local"),
        ("crate", "local", "built-from", "crate"),
        ("nesting", "artefact", "contains", "artefact"),
        ("root", "artefact", "contains", "intent"),
        (
            "root",
            "intent",
            "requires",
            "path soname slot feature firmware unit dbus kmod account group package local resource product",
        ),
        ("module", "intent", "requires wants", "intent"),
        (
            "typed-need",
            "intent debian local resource product",
            "requires wants",
            "path soname slot feature firmware unit dbus kmod account group package",
        ),
        ("needed", "file", "requires", "soname"),
        ("interpreter", "file", "requires", "path"),
        ("note-required", "file", "requires", "soname feature"),
        ("note-required", "feature", "has-member", "soname"),
        ("note-required", "feature", "requires", "soname"),
        ("note-recommended", "file", "wants", "soname feature"),
        ("note-recommended", "feature", "has-member", "soname"),
        ("note-recommended", "feature", "requires", "soname"),
        ("note-suggested", "file", "wants", "soname feature"),
        ("note-suggested", "feature", "has-member", "soname"),
        ("note-suggested", "feature", "requires", "soname"),
        ("shebang", "file", "requires", "path"),
        ("exec", "file", "requires", "path"),
        ("registry", "file", "requires wants", "slot"),
        ("registry", "slot", "has-member", "debian local"),
        ("kernel-dependency", "file", "requires", "kmod"),
        ("softdep", "file", "wants", "kmod"),
        ("weakdep", "file", "observes", "kmod"),
        ("firmware", "file", "observes", "firmware"),
        ("undeclared", "file", "requires wants", "soname path slot"),
        ("observed", "debian local", "requires", "package"),
    ];

    /// Every relation, once.
    const RELATIONS: [Relation; 13] = [
        Relation::Requires(Strength::Hard),
        Relation::Requires(Strength::Soft),
        Relation::OrderedAfter,
        Relation::Uses,
        Relation::RunsOn,
        Relation::LocatedAt,
        Relation::PoweredBy,
        Relation::UplinkedVia,
        Relation::HasMember,
        Relation::Contains,
        Relation::BuiltFrom,
        Relation::Reads,
        Relation::Observes,
    ];

    #[test]
    fn the_grammar_admits_exactly_the_edges_the_specification_lists() {
        // Combinatorial, exhaustive: every derivation, every kind at either
        // end, every relation.
        for derivation in Derivation::EVERY {
            for from in kinds() {
                for relation in RELATIONS {
                    for to in kinds() {
                        let listed =
                            SPECIFICATION
                                .iter()
                                .any(|&(word, starts, relations, ends)| {
                                    word == derivation.word()
                                        && named(starts).contains(&from)
                                        && relations.split(' ').any(|word| word == relation.word())
                                        && named(ends).contains(&to)
                                });
                        assert_eq!(
                            derivation.admits(from, relation, to),
                            listed,
                            "{} from {from:?} {} to {to:?}",
                            derivation.word(),
                            relation.word()
                        );
                    }
                }
            }
        }
    }

    /// Verifies: REQ-IMAGE-347. Technique: exhaustive. Oracle: specification.
    /// What `Composition::resolve` walks ends and reads every edge it is
    /// given: from an interface the grammar draws an edge to another
    /// interface only from a feature to a soname and from an account or a
    /// group to a package -- whose members are components, which have no
    /// interface below them --, and to anything else only a membership.
    #[test]
    fn from_an_interface_the_grammar_reaches_a_component_only_as_a_member_and_two_interfaces_deep_at_most()
     {
        let interface = |kind: Kind| matches!(kind, Kind::Interface(_));
        let mut between = Vec::new();
        for derivation in Derivation::EVERY {
            for from in kinds().into_iter().filter(|kind| interface(*kind)) {
                for relation in RELATIONS {
                    for to in kinds() {
                        if !derivation.admits(from, relation, to) {
                            continue;
                        }
                        if interface(to) {
                            between.push((from, to));
                        } else {
                            assert_eq!(
                                relation,
                                Relation::HasMember,
                                "{} from {from:?} to {to:?}",
                                derivation.word()
                            );
                        }
                    }
                }
            }
        }
        between.sort_by_key(|pair| format!("{pair:?}"));
        between.dedup();
        assert_eq!(
            between,
            [
                (
                    Kind::Interface(Namespace::Account),
                    Kind::Interface(Namespace::Package)
                ),
                (
                    Kind::Interface(Namespace::Feature),
                    Kind::Interface(Namespace::Soname)
                ),
                (
                    Kind::Interface(Namespace::Group),
                    Kind::Interface(Namespace::Package)
                ),
            ]
        );
    }

    #[test]
    fn every_derivation_has_a_word_and_says_whether_it_needs_evidence() {
        let words: Vec<&str> = Derivation::EVERY
            .into_iter()
            .map(Derivation::word)
            .collect();
        let mut sorted = words.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), Derivation::EVERY.len(), "a word named twice");
        let needing: Vec<&str> = Derivation::EVERY
            .into_iter()
            .filter(|derivation| derivation.needs_evidence())
            .map(Derivation::word)
            .collect();
        assert_eq!(needing, ["undeclared", "observed"]);
    }

    #[test]
    fn a_declared_relation_is_kept_before_an_observed_one() {
        // The graph keeps the first of two reasons for one edge.
        let declared = Reason {
            derivation: Derivation::Field(Field::Depends),
            evidence: "libc6 (>= 2.41)".to_owned(),
        };
        let observed = Reason {
            derivation: Derivation::Observed,
            evidence: "/usr/bin/x needs libc.so.6".to_owned(),
        };
        assert!(declared < observed);
        assert!(Derivation::Note(Priority::Required) < Derivation::Note(Priority::Suggested));
    }

    #[test]
    fn a_reason_reads_back_as_itself_and_refuses_what_it_is_not() {
        for derivation in Derivation::EVERY {
            for evidence in ["", "libc6 (>= 2.41)", "a: b"] {
                let reason = Reason {
                    derivation,
                    evidence: evidence.to_owned(),
                };
                let text = reason.canonical();
                assert_eq!(Reason::read(&text), Ok(reason));
            }
        }
        assert_eq!(
            Reason {
                derivation: Derivation::Needed,
                evidence: "x".to_owned()
            }
            .to_string(),
            "needed: x"
        );
        for (text, why) in [
            ("needs", "no derivation is so named"),
            ("needed: ", "its evidence is empty"),
        ] {
            assert_eq!(
                Reason::read(text),
                Err(NoReason {
                    text: text.to_owned(),
                    why
                })
            );
        }
        assert_eq!(
            Reason::read("x").map_err(|error| error.to_string()),
            Err("\"x\" is no reason: no derivation is so named".to_owned())
        );
    }

    #[test]
    fn every_node_has_its_kind() {
        let kinds: Vec<Kind> = [
            "artefact:system",
            "intent:base",
            "component:debian:libc6_2.41-12_amd64",
            "component:local:atomos@1",
            "component:resource:sysctl:sysctl:a",
            "component:product:ldconfig",
            "component:crate:a@1",
            "interface:soname:libc.so.6",
            "object:uid:0",
            "file:system:/x",
        ]
        .into_iter()
        .map(|text| {
            Kind::of(
                &Node::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            )
        })
        .collect();
        assert_eq!(
            kinds,
            [
                Kind::Artefact,
                Kind::Intent,
                Kind::Debian,
                Kind::Local,
                Kind::Resource,
                Kind::Product,
                Kind::Crate,
                Kind::Interface(Namespace::Soname),
                Kind::Object,
                Kind::File,
            ]
        );
    }
}
