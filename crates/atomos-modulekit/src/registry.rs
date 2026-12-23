// SPDX-License-Identifier: Apache-2.0

//! The set of modules a build may use, in the order their steps run.
//!
//! A registry is handed to the engine rather than discovered by it: a build
//! that could pick up whatever happens to be linked in is a build whose
//! contents depend on the binary rather than on the configuration.
//!
//! It is made whole, from every module at once, and refused whole: two
//! modules under one name, an `after` list that names a module that is not
//! there, lists that go round in a circle, and migrations the modules
//! declare that do not hold together ([`crate::migration::check`]) are each
//! an error of making it. A registry that exists is one that has an order, so asking for the
//! order cannot fail -- and nothing that asks for it has a failure to pass
//! over (decision 0159).
//!
//! The order is the one dependency model's ([`atomos_graph`]): every module
//! one level after the last of the modules it names, a level in the order
//! of the names.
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

use std::collections::BTreeMap;

use atomos_config::schema::Config;
use atomos_graph::{Builder, Relation};

use crate::migration::check::{self, Finding};
use crate::module::{Module, Runs};

/// What the standard library works out of a module from its sources,
/// never written by the module (§13, Q-082).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Derived {
    /// What invalidates the module's cached results: a number that changes
    /// whenever the module's source, a module it reaches or a crate
    /// underneath does (§13).
    pub epoch: u64,
    /// Whether the module's steps can install packages: the results of
    /// every step from the first such one on are kept under the state of
    /// the archive as well, so that a security update reaches them (Q-082).
    pub installs: bool,
}

impl Derived {
    /// What was worked out: its `epoch`, and whether it `installs`.
    #[must_use]
    pub const fn new(epoch: u64, installs: bool) -> Self {
        Self { epoch, installs }
    }
}

/// The modules available to a build, in the order their steps run.
pub struct Registry {
    /// Level after level, each level in the order of the names.
    modules: Vec<Box<dyn Module>>,
    /// What was worked out of each module of `modules`, in their order.
    derived: Vec<Derived>,
    /// Where each module is in `modules`, by its name.
    places: BTreeMap<&'static str, usize>,
    /// How many modules each level holds.
    levels: Vec<usize>,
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

/// A circle of `after` lists: modules each of which comes after another of
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cycle {
    /// Every module caught in it, by name.
    pub members: Vec<&'static str>,
    /// A shortest path round it, from the first of them: each comes after
    /// the next, and the last after the first.
    pub path: Vec<&'static str>,
}

/// Why a registry cannot be made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Two modules under one name.
    #[error("two modules are registered as {0:?}; one of them would never be reached")]
    Duplicate(&'static str),

    /// A module comes after one that is not there.
    #[error(
        "a module declares that it comes after a module that is not registered. Either that module \
         belongs in the build or the declaration is stale"
    )]
    Unregistered(#[source] atomos_graph::Error<&'static str>),

    /// The declared order cannot be satisfied.
    #[error(
        "the modules' after lists go round: {}. No order satisfies all of them; one declaration \
         in each is wrong",
        paths(.0)
    )]
    Cycles(Vec<Cycle>),

    /// The modules' migrations do not hold together: each finding with its
    /// rule and the line that declares it.
    #[error("the modules' migrations do not hold together:\n{}", said(.0))]
    Migrations(Vec<Finding>),
}

/// Each finding on a line of its own.
fn said(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Each cycle's path, in words, back to where it started.
fn paths(cycles: &[Cycle]) -> String {
    cycles
        .iter()
        .map(|cycle| match cycle.path.first() {
            Some(&first) => {
                let mut path = cycle.path.clone();
                path.push(first);
                path.join(" comes after ")
            }
            // A cycle made by hand, without its path: its members, then.
            None => format!("a cycle among {}", cycle.members.join(", ")),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

impl Registry {
    /// The registry of these modules, what each is worked out to be taken
    /// from `derive` by its name: the standard library's derivation from
    /// the modules' sources, or a test's.
    ///
    /// # Errors
    ///
    /// [`Error::Duplicate`] if two have one name: silently replacing one
    /// would leave a build running code nobody asked for.
    /// [`Error::Unregistered`] if a module's `after` list names one that is
    /// not among them, and [`Error::Cycles`] if the lists go round, each
    /// naming what is involved rather than reporting that sorting failed.
    /// [`Error::Migrations`] if their migrations do not hold together.
    pub fn new(
        modules: Vec<Box<dyn Module>>,
        derive: impl Fn(&'static str) -> Derived,
    ) -> Result<Self, Error> {
        let mut by_name: BTreeMap<&'static str, Box<dyn Module>> = BTreeMap::new();
        for module in modules {
            let id = module.id();
            if by_name.insert(id, module).is_some() {
                return Err(Error::Duplicate(id));
            }
        }
        let mut builder = Builder::new();
        for (&id, module) in &by_name {
            builder.node(id);
            for &predecessor in module.after() {
                builder.edge(id, Relation::OrderedAfter, predecessor, "");
            }
        }
        let findings = check::findings(
            &by_name
                .iter()
                .map(|(&id, module)| (id, module.migrations()))
                .collect(),
        );
        if !findings.is_empty() {
            return Err(Error::Migrations(findings));
        }
        let graph = builder.build().map_err(Error::Unregistered)?;
        let order = graph.order(Relation::orders).map_err(|error| {
            Error::Cycles(
                error
                    .cycles
                    .iter()
                    .map(|cycle| Cycle {
                        members: cycle.members.iter().map(|&&name| name).collect(),
                        path: cycle.path.iter().map(|step| *step.from).collect(),
                    })
                    .collect(),
            )
        })?;
        let levels = order.levels().iter().map(Vec::len).collect();
        let mut modules = Vec::with_capacity(by_name.len());
        let mut places = BTreeMap::new();
        for node in order.iter() {
            let id = graph[node];
            places.insert(id, modules.len());
            modules.extend(by_name.remove(id));
        }
        let derived = modules.iter().map(|module| derive(module.id())).collect();
        Ok(Self {
            modules,
            derived,
            places,
            levels,
        })
    }

    /// The module registered under a name.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&dyn Module> {
        self.places
            .get(id)
            .map(|&place| self.modules[place].as_ref())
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
    /// Every module comes after the ones it named. Where the declarations
    /// leave a choice, the name decides -- so the order is the same on every
    /// machine and in every run, which is what makes a plan comparable (§13).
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

    /// Every program of atomos's own a module runs for some configuration
    /// ([`Module::programs`]), in the modules' order: what a release puts
    /// beside the command line for the modules.
    #[must_use]
    pub fn programs(&self) -> Vec<&'static atomos_programs::Program> {
        self.ordered()
            .flat_map(|module| module.programs().iter().map(|runs| runs.program))
            .collect()
    }

    /// The order's levels by name: each module one level after the last of
    /// the modules it names, so that a level's modules name none of each
    /// other.
    #[must_use]
    pub fn levels(&self) -> Vec<Vec<&'static str>> {
        let mut ids = self.ordered().map(Module::id);
        self.levels
            .iter()
            .map(|&size| ids.by_ref().take(size).collect())
            .collect()
    }
}
