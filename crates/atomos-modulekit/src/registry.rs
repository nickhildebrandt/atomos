// SPDX-License-Identifier: Apache-2.0

//! The set of modules a build may use, the order their steps run in, and
//! what each needs of the others.
//!
//! A registry is handed to the engine rather than discovered by it: a build
//! that could pick up whatever happens to be linked in is a build whose
//! contents depend on the binary rather than on the configuration.
//!
//! It is made whole, from every module at once, and refused whole: two
//! modules under one name, a need or an `after` list that names a module
//! that is not there, one module named both as a need and in the `after`
//! list, needs and lists that go round in a circle, and migrations the
//! modules declare that do not hold together ([`crate::migration::check`])
//! are each an error of making it. A registry that exists is one that has
//! an order, so asking for the order cannot fail -- and nothing that asks
//! for it has a failure to pass over (decision 0159).
//!
//! **One graph, kept.** Every module is a node of the one dependency
//! model's graph ([`atomos_graph`]) and every declaration an edge of it: an
//! `after` entry is [`Relation::OrderedAfter`], a need on the module's own
//! machine [`Relation::Requires`] (hard), and a need somewhere in its
//! project [`Relation::Uses`]. The registry keeps that graph, and every
//! question about modules is a question to it, never a walk of its own:
//!
//! - the order: every module one level after the last of the modules it
//!   needs on its machine or names in its `after` list, a level in the
//!   order of the names ([`Registry::ordered`], [`Registry::levels`]);
//! - what comes before a module's steps ([`Registry::before`]);
//! - a machine's modules: the closure of what its configuration asks for
//!   under the needs on its machine, each pulled module with the chain of
//!   needs that brought it (Q-464; [`Registry::instances`]);
//! - a project's needs across machines, never placed, refused with the
//!   machine best suited to carry them ([`Registry::in_project`]).
//!
//! What invalidates a module's cached results and whether its steps can
//! install packages ([`Derived`], §13 and Q-082) are no module's to say:
//! a registry is made with the one derivation that works both out for
//! every module it holds -- the standard library's, from the modules'
//! sources at compile time -- and the engine asks the registry. A module
//! has no method that could answer with a number of its own, so the
//! number somebody forgets to raise cannot be written.
//!
//! This crate knows no concrete module (§5). It knows how to hold them, how
//! to refuse them, and how to put them in an order -- and nothing about
//! what any of them does.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_composition::ResourceKind;
use atomos_config::schema::Config;
use atomos_graph::{Builder, Direction, Graph, Relation, Strength};

use crate::declare::{Base, Framing};
use crate::instances::{Instances, Presence};
use crate::migration::check::{self, Finding};
use crate::module::{Module, ModuleId, Packs, Runs};

/// The way one module names another: the three declarations a module has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Declaration {
    /// Its `after` list ([`Module::after`]): an order and nothing more.
    After,
    /// A need on its own machine ([`Module::same_machine`]).
    SameMachine,
    /// A need somewhere in its project ([`Module::in_project`]).
    InProject,
}

impl Declaration {
    /// The relation of the one model the declaration is an edge of.
    #[must_use]
    pub fn relation(self) -> Relation {
        match self {
            Self::After => Relation::OrderedAfter,
            Self::SameMachine => Relation::Requires(Strength::Hard),
            Self::InProject => Relation::Uses,
        }
    }

    /// `from` and `to` in the words of the declaration: "storage needs zfs
    /// on its machine".
    #[must_use]
    pub fn said(self, from: ModuleId, to: ModuleId) -> String {
        match self {
            Self::After => format!("{from} comes after {to}"),
            Self::SameMachine => format!("{from} needs {to} on its machine"),
            Self::InProject => format!("{from} needs {to} in its project"),
        }
    }
}

/// What `first` already says of `second`, two declarations of one module
/// naming the same other, where it says it; nothing where each says
/// something the other does not, or where both are one declaration said
/// twice.
fn redundant(first: Declaration, second: Declaration) -> Option<&'static str> {
    match (first, second) {
        (Declaration::After, Declaration::SameMachine)
        | (Declaration::SameMachine, Declaration::After) => {
            Some("a need on its machine orders as an after does, and comes with it")
        }
        (Declaration::SameMachine, Declaration::InProject)
        | (Declaration::InProject, Declaration::SameMachine) => {
            Some("a need on its machine is in its project wherever the module is")
        }
        _ => None,
    }
}

impl fmt::Display for Declaration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::After => "in its after list",
            Self::SameMachine => "as a need on its machine",
            Self::InProject => "as a need in its project",
        })
    }
}

/// One part of a module's epoch: its name and its SHA-256
/// (`atomos_epoch::Derived::parts`).
pub type Part = (&'static str, [u8; 32]);

/// What the standard library works out of a module from its sources,
/// never written by the module (§13, Q-082).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Derived {
    /// What invalidates the module's cached results: a SHA-256 that
    /// changes whenever the module's source, a module it reaches or a
    /// crate underneath does (§13, decision 0007).
    pub epoch: [u8; 32],
    /// What the epoch is made of, part by part, in their order: what a
    /// build's record keeps, so that the next build that runs the module's
    /// steps again says which part moved. None where nothing worked it
    /// out of the module's sources -- a test's module.
    pub parts: &'static [&'static Part],
    /// Whether the module's steps can install packages: the results of
    /// every step from the first such one on are kept under the state of
    /// the archive as well, so that a security update reaches them (Q-082).
    pub installs: bool,
}

impl Derived {
    /// What was worked out: its `epoch`, and whether it `installs`, of
    /// parts not said.
    #[must_use]
    pub const fn new(epoch: [u8; 32], installs: bool) -> Self {
        Self {
            epoch,
            parts: &[],
            installs,
        }
    }

    /// The same, its epoch made of `parts`.
    #[must_use]
    pub const fn of_parts(self, parts: &'static [&'static Part]) -> Self {
        Self { parts, ..self }
    }
}

/// The modules available to a build, in the order their steps run, and the
/// graph of what each declares of the others.
pub struct Registry {
    /// Level after level, each level in the order of the names.
    modules: Vec<Box<dyn Module>>,
    /// What was worked out of each module of `modules`, in their order.
    derived: Vec<Derived>,
    /// Where each module is in `modules`, by its identity.
    places: BTreeMap<ModuleId, usize>,
    /// How many modules each level holds.
    levels: Vec<usize>,
    /// Every module a node, every declaration an edge.
    graph: Graph<ModuleId, Declaration>,
    /// The base modules' framings ([`Registry::with_bases`]).
    bases: Vec<&'static Framing>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A module is code and has nothing to print; the useful thing is which
        // ones are there, in their order.
        formatter
            .debug_struct("Registry")
            .field(
                "modules",
                &self.ordered().map(Module::id).collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// One declaration of a circle: `from` names `to`, as `declaration` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    /// The module that names the next.
    pub from: ModuleId,
    /// How it names it.
    pub declaration: Declaration,
    /// The module it names.
    pub to: ModuleId,
}

impl fmt::Display for Link {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.declaration.said(self.from, self.to))
    }
}

/// A circle of needs and `after` lists: modules each of which waits for
/// another of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cycle {
    /// Every module caught in it.
    pub members: Vec<ModuleId>,
    /// A shortest way round it, from the first of them back to it, each
    /// declaration that makes it.
    pub path: Vec<Link>,
}

/// Why a registry cannot be made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Two modules under one name.
    #[error("two modules are registered as {0}; one of them would never be reached")]
    Duplicate(ModuleId),

    /// A module names one that is not there.
    #[error(
        "a module names a module that is not registered, as a need or in its after list. Either \
         that module belongs in the build or the declaration is stale"
    )]
    Unregistered(#[source] atomos_graph::Error<ModuleId>),

    /// A module names another twice where one declaration already says the
    /// other: as a need on its machine and in its `after` list, or as a
    /// need on its machine and in its project. An `after` and a need in the
    /// project say two things -- the order where both are on one machine,
    /// and that the project has it -- and are no such pair.
    #[error("{module} names {named} twice, {first} and {second}: one is enough -- {why}")]
    Twice {
        /// The module that names it.
        module: ModuleId,
        /// The module it names twice.
        named: ModuleId,
        /// The first way it names it.
        first: Declaration,
        /// The second.
        second: Declaration,
        /// What the one says of the other.
        why: &'static str,
    },

    /// The declared needs and orders cannot be satisfied.
    #[error(
        "the modules' needs and after lists go round: {}. No order satisfies all of them; one \
         declaration in each is wrong",
        paths(.0)
    )]
    Cycles(Vec<Cycle>),

    /// The modules' migrations do not hold together: each finding with its
    /// rule and the line that declares it.
    #[error("the modules' migrations do not hold together:\n{}", said(.0))]
    Migrations(Vec<Finding>),

    /// A base module's framing names a module that is not registered.
    #[error("a framing frames as {0}, which is not registered: it would frame nothing")]
    Unbased(ModuleId),

    /// Two framings frame as one base module.
    #[error("two framings frame as {0}: a base module frames by its one")]
    BasedTwice(ModuleId),

    /// Two base modules own one kind of resource.
    #[error("{first} and {second} both own the kind {kind}: one kind, one base module")]
    OwnedTwice {
        /// The kind, by its word.
        kind: &'static str,
        /// The base module that owned it first.
        first: ModuleId,
        /// The other.
        second: ModuleId,
    },
}

/// Each finding, or each unmet need, on a line of its own.
fn said<T: ToString>(lines: &[T]) -> String {
    lines
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Each cycle's path, in words, back to where it started.
fn paths(cycles: &[Cycle]) -> String {
    cycles
        .iter()
        .map(|cycle| {
            if cycle.path.is_empty() {
                // A cycle made by hand, without its path: its members, then.
                let members: Vec<&str> = cycle.members.iter().map(|id| id.word()).collect();
                return format!("a cycle among {}", members.join(", "));
            }
            cycle
                .path
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// A need across machines that no machine of the project meets (Q-464):
/// nothing is placed across machines, and the refusal names where it would
/// go best.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unplaced {
    /// The machine whose module needs it.
    pub machine: String,
    /// Its module that needs it.
    pub module: ModuleId,
    /// The module it needs in its project.
    pub needs: ModuleId,
    /// The machine best suited to carry it: the one it would pull the
    /// fewest modules onto, the needing machine first among equals, then
    /// the project's order.
    pub best: String,
    /// What the needed module would pull onto `best` that it does not have
    /// yet, the needed module included.
    pub brings: Vec<ModuleId>,
}

impl fmt::Display for Unplaced {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let brings: Vec<&str> = self.brings.iter().map(|id| id.word()).collect();
        write!(
            formatter,
            "{} on {} needs {} in its project, and no machine of the project has it; nothing is \
             placed across machines (Q-464). The machine best suited to carry it is {}, where it \
             would bring {}",
            self.module,
            self.machine,
            self.needs,
            self.best,
            brings.join(", ")
        )
    }
}

/// Every need across machines a project leaves unmet, refused together.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", said(.0))]
pub struct Unmet(pub Vec<Unplaced>);

impl Registry {
    /// The registry of these modules, what each is worked out to be taken
    /// from `derive` by its identity: the standard library's derivation from
    /// the modules' sources, or a test's.
    ///
    /// # Errors
    ///
    /// [`Error::Duplicate`] if two have one name: silently replacing one
    /// would leave a build running code nobody asked for.
    /// [`Error::Unregistered`] if a module's needs or `after` list name one
    /// that is not among them, [`Error::Twice`] if one module names another
    /// in two ways, and [`Error::Cycles`] if the needs and lists go round,
    /// each naming what is involved rather than reporting that sorting
    /// failed. [`Error::Migrations`] if their migrations do not hold
    /// together.
    pub fn new(
        modules: Vec<Box<dyn Module>>,
        derive: impl Fn(ModuleId) -> Derived,
    ) -> Result<Self, Error> {
        let mut by_name: BTreeMap<ModuleId, Box<dyn Module>> = BTreeMap::new();
        for module in modules {
            let id = module.id();
            if by_name.insert(id, module).is_some() {
                return Err(Error::Duplicate(id));
            }
        }
        let mut builder = Builder::new();
        for (&id, module) in &by_name {
            builder.node(id);
            let mut named: BTreeMap<ModuleId, Declaration> = BTreeMap::new();
            for (declaration, list) in [
                (Declaration::After, module.after()),
                (Declaration::SameMachine, module.same_machine()),
                (Declaration::InProject, module.in_project()),
            ] {
                for &to in list {
                    if let Some((first, why)) = named
                        .get(&to)
                        .and_then(|&first| Some((first, redundant(first, declaration)?)))
                    {
                        return Err(Error::Twice {
                            module: id,
                            named: to,
                            first,
                            second: declaration,
                            why,
                        });
                    }
                    named.insert(to, declaration);
                    builder.edge(id, declaration.relation(), to, declaration);
                }
            }
        }
        let findings = check::findings(
            &by_name
                .iter()
                .map(|(&id, module)| (id.word(), module.migrations()))
                .collect(),
        );
        if !findings.is_empty() {
            return Err(Error::Migrations(findings));
        }
        let graph = builder.build().map_err(Error::Unregistered)?;
        let levels: Vec<Vec<ModuleId>> = {
            let order = graph.order(Relation::orders).map_err(|error| {
                Error::Cycles(
                    error
                        .cycles
                        .iter()
                        .map(|cycle| Cycle {
                            members: cycle.members.iter().map(|&&id| id).collect(),
                            path: cycle
                                .path
                                .iter()
                                .map(|step| Link {
                                    from: *step.from,
                                    declaration: *step.reason,
                                    to: *step.to,
                                })
                                .collect(),
                        })
                        .collect(),
                )
            })?;
            order
                .levels()
                .iter()
                .map(|level| level.iter().map(|&node| graph[node]).collect())
                .collect()
        };
        let mut ordered = Vec::with_capacity(by_name.len());
        let mut places = BTreeMap::new();
        for &id in levels.iter().flatten() {
            places.insert(id, ordered.len());
            ordered.extend(by_name.remove(&id));
        }
        let derived = ordered.iter().map(|module| derive(module.id())).collect();
        Ok(Self {
            modules: ordered,
            derived,
            places,
            levels: levels.iter().map(Vec::len).collect(),
            graph,
            bases: Vec::new(),
        })
    }

    /// The same registry, with `bases` the framings of its base modules:
    /// what frames a declaration as a base module's ([`Framing`],
    /// [`crate::declare::Declarations::within`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unbased`] for a framing of a module not registered,
    /// [`Error::BasedTwice`] for a second framing of one module, and
    /// [`Error::OwnedTwice`] for a kind two base modules own.
    pub fn with_bases(mut self, bases: impl IntoIterator<Item = Base>) -> Result<Self, Error> {
        for base in bases {
            let module = base.framing().module();
            if !self.places.contains_key(&module) {
                return Err(Error::Unbased(module));
            }
            if self.bases.iter().any(|framing| framing.module() == module) {
                return Err(Error::BasedTwice(module));
            }
            for &kind in base.framing().kinds() {
                if let Some(first) = self.owner(kind) {
                    return Err(Error::OwnedTwice {
                        kind: kind.word(),
                        first,
                        second: module,
                    });
                }
            }
            self.bases.push(base.framing());
        }
        Ok(self)
    }

    /// The base module that alone declares resources of `kind`, if one
    /// does ([`crate::declare::Framing::owning`]).
    #[must_use]
    pub fn owner(&self, kind: ResourceKind) -> Option<ModuleId> {
        self.bases
            .iter()
            .find(|framing| framing.kinds().contains(&kind))
            .map(|framing| framing.module())
    }

    /// How the base module that owns `kind` lays what is realised of it,
    /// where it lays it itself ([`crate::declare::Framing::laid_by`]): what
    /// the engine's executor lays an entry of the kind through.
    #[must_use]
    pub fn layer(&self, kind: ResourceKind) -> Option<crate::declare::Lay> {
        self.bases
            .iter()
            .find(|framing| framing.kinds().contains(&kind))
            .and_then(|framing| framing.lay())
    }

    /// Whether `framing` is a base module's registered framing: the very
    /// one, never another of its module.
    pub(crate) fn frames(&self, framing: &Framing) -> bool {
        self.bases
            .iter()
            .any(|&registered| std::ptr::eq(registered, framing))
    }

    /// The module registered as `id`.
    #[must_use]
    pub fn get(&self, id: ModuleId) -> Option<&dyn Module> {
        self.places
            .get(&id)
            .map(|&place| self.modules[place].as_ref())
    }

    /// The module registered under `name`, as a person writes it: what a
    /// command asks about.
    #[must_use]
    pub fn named(&self, name: &str) -> Option<&dyn Module> {
        self.ordered().find(|module| module.id().word() == name)
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.modules.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }

    /// The modules in the order their steps must run.
    ///
    /// Every module comes after the ones it needs on its machine and the
    /// ones it names in its `after` list. Where the declarations leave a
    /// choice, the name decides -- so the order is the same on every
    /// machine and in every run, which is what makes a plan comparable
    /// (§13).
    pub fn ordered(&self) -> impl ExactSizeIterator<Item = &dyn Module> {
        self.modules.iter().map(AsRef::as_ref)
    }

    /// The modules in the order their steps must run, as [`Self::ordered`],
    /// each with what was worked out of it.
    pub fn derived(&self) -> impl ExactSizeIterator<Item = (&dyn Module, Derived)> {
        self.ordered().zip(self.derived.iter().copied())
    }

    /// The programs of atomos's own the modules run for `config`, in the
    /// modules' order: of each module's [`Module::programs`], those it
    /// [`Module::runs`] -- never one it does not name.
    #[must_use]
    pub fn runs(&self, config: &Config) -> Vec<Runs> {
        self.ordered()
            .flat_map(|module| {
                module
                    .programs()
                    .iter()
                    .filter(move |runs| module.runs(config, runs.program))
                    .copied()
            })
            .collect()
    }

    /// The container images of atomos's own the modules pack for `config`,
    /// in the modules' order: of each module's [`Module::images`], those it
    /// [`Module::packs`] -- never one it does not name.
    #[must_use]
    pub fn images(&self, config: &Config) -> Vec<Packs> {
        self.ordered()
            .flat_map(|module| {
                module
                    .images()
                    .iter()
                    .filter(move |image| module.packs(config, image))
                    .copied()
            })
            .collect()
    }

    /// Every program of atomos's own a module runs for some configuration
    /// ([`Module::programs`]) or packs into a container image for one
    /// ([`Module::images`]), in the modules' order: what a release puts
    /// beside the command line for the modules.
    #[must_use]
    pub fn programs(&self) -> Vec<&'static atomos_programs::Program> {
        self.ordered()
            .flat_map(|module| {
                let runs = module.programs().iter().map(|runs| runs.program);
                runs.chain(module.images().iter().map(|image| image.program))
            })
            .collect()
    }

    /// The order's levels: each module one level after the last of the
    /// modules it needs on its machine or names in its `after` list, so
    /// that a level's modules name none of each other.
    #[must_use]
    pub fn levels(&self) -> Vec<Vec<ModuleId>> {
        let mut ids = self.ordered().map(Module::id);
        self.levels
            .iter()
            .map(|&size| ids.by_ref().take(size).collect())
            .collect()
    }

    /// Every module whose steps come before `id`'s: what it needs on its
    /// machine and names in its `after` list, and what those do in turn --
    /// a module with no steps of its own does not break the chain. Nothing
    /// for a module that is not registered.
    #[must_use]
    pub fn before(&self, id: ModuleId) -> BTreeSet<ModuleId> {
        self.reached(id, Direction::Dependencies, Relation::orders)
    }

    /// The modules that need `id` on their machine, directly: who a
    /// removal of it is refused for (Q-488), and what `atomos module show`
    /// lists as its users.
    #[must_use]
    pub fn users(&self, id: ModuleId) -> Vec<ModuleId> {
        self.graph.node(&id).map_or_else(Vec::new, |node| {
            self.graph
                .dependents(node)
                .filter(|step| step.relation == Declaration::SameMachine.relation())
                .map(|step| *step.from)
                .collect()
        })
    }

    /// The modules of a machine: every registered module `selected` takes
    /// -- what its configuration asks for -- and everything those need on
    /// their machine, transitively, each pulled module with a shortest chain
    /// of needs from a selected one (Q-464).
    ///
    /// The one computation of a machine's modules: the closure of the
    /// registry's own graph under its needs on one machine, so that the
    /// plan, `validate` and the composition's roots (decision 0264) read
    /// one answer.
    #[must_use]
    pub fn instances(&self, selected: impl Fn(ModuleId) -> bool) -> Instances {
        let roots: Vec<atomos_graph::Node> = self
            .graph
            .nodes()
            .filter(|&node| selected(self.graph[node]))
            .collect();
        let on_machine = |relation: Relation| relation == Declaration::SameMachine.relation();
        let reached = self
            .graph
            .closure(&roots, Direction::Dependencies, on_machine);
        let mut members: BTreeMap<ModuleId, Presence> = BTreeMap::new();
        for node in reached {
            let presence = if roots.contains(&node) {
                Presence::Selected
            } else {
                // The shortest chain from any selected module, the first
                // selected one among the shortest: the same answer however
                // the selection was handed over.
                let chain = roots
                    .iter()
                    .filter_map(|&root| {
                        self.graph
                            .chain(root, node, Direction::Dependencies, on_machine)
                    })
                    .min_by_key(Vec::len)
                    .map_or_else(Vec::new, |steps| {
                        let mut chain: Vec<ModuleId> =
                            steps.iter().map(|step| *step.from).collect();
                        chain.push(self.graph[node]);
                        chain
                    });
                Presence::Needed { chain }
            };
            members.insert(self.graph[node], presence);
        }
        Instances::new(
            self.ordered()
                .map(Module::id)
                .filter_map(|id| members.remove(&id).map(|presence| (id, presence)))
                .collect(),
        )
    }

    /// Every need across machines the project's machines leave unmet: a
    /// module of one machine that needs a module in its project that no
    /// machine has (Q-464). `machines` are the project's, by name, each
    /// with its modules, in the project's order.
    ///
    /// # Errors
    ///
    /// [`Unmet`], every unmet need of every machine, each naming the
    /// machine best suited to carry what it needs: nothing across machines
    /// is placed, and nothing is silent.
    pub fn in_project(&self, machines: &[(&str, &Instances)]) -> Result<(), Unmet> {
        let present: BTreeSet<ModuleId> = machines
            .iter()
            .flat_map(|(_, instances)| instances.iter().map(|(id, _)| id))
            .collect();
        let mut unmet = Vec::new();
        for &(machine, instances) in machines {
            for declared in instances.iter().filter_map(|(module, _)| self.get(module)) {
                let module = declared.id();
                for &needs in declared.in_project() {
                    if present.contains(&needs) {
                        continue;
                    }
                    let (best, brings) = self.best_suited(machines, machine, needs);
                    unmet.push(Unplaced {
                        machine: machine.to_owned(),
                        module,
                        needs,
                        best,
                        brings,
                    });
                }
            }
        }
        if unmet.is_empty() {
            Ok(())
        } else {
            Err(Unmet(unmet))
        }
    }

    /// The machine of `machines` that `needs` would pull the fewest modules
    /// onto, with what it would bring there: `asking`, the machine whose
    /// module needs it, first among equals, then the project's order.
    fn best_suited(
        &self,
        machines: &[(&str, &Instances)],
        asking: &str,
        needs: ModuleId,
    ) -> (String, Vec<ModuleId>) {
        let brought = self.instances(|id| id == needs);
        machines
            .iter()
            .enumerate()
            .map(|(place, &(machine, instances))| {
                let brings: Vec<ModuleId> = brought
                    .iter()
                    .map(|(id, _)| id)
                    .filter(|&id| !instances.contains(id))
                    .collect();
                ((brings.len(), machine != asking, place), machine, brings)
            })
            .min_by_key(|(rank, ..)| *rank)
            .map_or_default(|(_, machine, brings)| (machine.to_owned(), brings))
    }

    /// Every module `id` reaches over the `selected` relations in
    /// `direction`, itself left out.
    fn reached(
        &self,
        id: ModuleId,
        direction: Direction,
        selected: impl Fn(Relation) -> bool,
    ) -> BTreeSet<ModuleId> {
        self.graph.node(&id).map_or_else(BTreeSet::new, |node| {
            self.graph
                .closure(&[node], direction, selected)
                .into_iter()
                .filter(|&reached| reached != node)
                .map(|reached| self.graph[reached])
                .collect()
        })
    }
}
