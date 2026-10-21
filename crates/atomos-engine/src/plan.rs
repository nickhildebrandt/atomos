// SPDX-License-Identifier: Apache-2.0

//! The plan: everything a build will do, worked out before it does any of it.
//!
//! Deriving the plan touches no filesystem, no network and no sandbox. It is a
//! pure function of the parsed configuration and the set of registered
//! modules, which is what lets a build be printed, compared and reasoned about
//! without running it — and what makes "the same configuration produces the
//! same plan" a property rather than a hope (§13).
//!
//! Auxiliary inputs are the one thing a plan needs from the machine, and they
//! are asked for **separately and explicitly**. A step that reads a file has to
//! say so, because without it the step would cache on the file's *name* and
//! editing the file would leave the build serving the old contents.
//!
//! Generated material — the public half of a key this build made
//! ([`crate::material`]) — is the second input beside the configuration, and it
//! is handed to the modules for the same reason: what a module takes from it
//! ends up in a step, and therefore in that step's key.

use std::collections::BTreeMap;

use atomos_config::Config;
use atomos_modulekit::sources::{Kind, Need, Source, SourceError, Sources};
use atomos_modulekit::step::Declared;
use atomos_modulekit::{Generated, Registry, Step};

use crate::keys::{AuxInput, Key};
use crate::order::Node;

/// One step, with everything decided about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// What to do.
    pub step: Step,
    /// The module that will do it.
    pub module: &'static str,
    /// Where its result is stored.
    pub key: Key,
    /// Whether the module can install packages, which decides whether this
    /// step's result depends on the state of the archive as well (Q-079).
    pub installs: bool,
}

/// Everything a build will do, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The steps, in the order they run.
    pub steps: Vec<Planned>,
}

impl Plan {
    /// How many steps there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    /// Whether the configuration asks for nothing at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Whether any step can install packages, which is what makes the state of
    /// the archive worth asking for (Q-079). A configuration that installs
    /// nothing never asks.
    #[must_use]
    pub fn installs(&self) -> bool {
        self.steps.iter().any(|step| step.installs)
    }

    /// Every container image a step writes, by reference, each once.
    #[must_use]
    pub fn pulls(&self) -> Vec<String> {
        let mut all: Vec<String> = Vec::new();
        for reference in self.steps.iter().flat_map(|planned| &planned.step.pulls) {
            if !all.contains(reference) {
                all.push(reference.clone());
            }
        }
        all
    }

    /// The key of the last step, which names the finished tree.
    ///
    /// A plan with no steps is the base image unchanged, so its key is the
    /// root — the same answer, arrived at by doing nothing.
    #[must_use]
    pub fn result(&self) -> Key {
        self.steps.last().map_or_else(Key::root, |step| step.key)
    }
}

/// What can go wrong before anything is built.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The registry cannot be put in an order.
    #[error("planning")]
    Registry(#[from] atomos_modulekit::registry::Error),

    /// A module cannot serve this configuration.
    #[error("planning")]
    Module(#[from] atomos_modulekit::module::Error),

    /// Two steps that are the same work under the same name.
    ///
    /// Not an error about the cache — an error about the plan. Two identical
    /// steps mean the second does nothing, and a build that silently does
    /// nothing twice is one whose log does not describe it (§6a).
    #[error(
        "planning: {module} asks for the same work twice: {summary:?}{}. \
         The second would do nothing, and a plan that lists it says otherwise",
        declared_as(.declared.as_ref())
    )]
    Duplicate {
        /// Which module.
        module: &'static str,
        /// What it asked for twice.
        summary: String,
        /// Where the configuration asked for it the second time.
        declared: Option<Declared>,
    },

    /// Steps that wait for each other in a circle: two declarations that
    /// cannot both hold (Q-106).
    #[error(
        "planning: these steps wait for each other, and no order satisfies them: {}. A step's \
         declared reads or writes are wrong, or a module's `after` contradicts what its steps \
         touch -- nothing in the plan is guessed to break the circle",
        waiting(.waits)
    )]
    Contradiction {
        /// Each step on the circle, the step it waits for, and why.
        waits: Vec<(String, String, String)>,
    },

    /// Something a step says it reads could not be read.
    #[error("planning: {name:?}, which a step reads{}", declared_as(.declared.as_ref()))]
    Unreadable {
        /// The path as the configuration wrote it.
        name: String,
        /// Where the configuration named it.
        declared: Option<Declared>,
        /// What the tree said.
        #[source]
        source: Box<SourceError>,
    },

    /// A step reads something nobody gathered.
    ///
    /// Only possible if the plan was derived from a different set of sources
    /// than the one [`gather`] saw — and keying the step as if it read nothing
    /// is exactly the defect auxiliary inputs exist to prevent, so it is said
    /// rather than papered over.
    #[error(
        "planning: {module} reads {name:?} and nothing gathered it. The plan and the sources it \
         was derived from do not match"
    )]
    Ungathered {
        /// Which module.
        module: &'static str,
        /// What it says it reads.
        name: String,
    },
}

/// Everything a plan needs that the configuration does not contain.
///
/// Two kinds of thing, and they are one type because they are one idea: what
/// comes from outside and must therefore reach a step's key. The digests of
/// what steps read, and the public halves of what this build generated
/// ([`crate::material`]).
///
/// Gathered by the caller with [`gather`], because reading files is the
/// caller's business and not the planner's: [`derive()`] takes this and touches
/// no filesystem, so the same configuration and the same auxiliary inputs
/// produce the same plan anywhere (§13).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Auxiliary {
    /// What each thing a step reads contains, by what the step declared: the
    /// name **and** what kind of thing it is, because one directory read with
    /// its dot files and without them is two different inputs.
    read: BTreeMap<Need, [u8; 32]>,
    /// What the build generated, as much of it as a module may see.
    generated: Generated,
}

impl Auxiliary {
    /// Nothing read and nothing generated.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Nothing read, and this generated.
    #[must_use]
    pub fn generating(generated: Generated) -> Self {
        Self {
            read: BTreeMap::new(),
            generated,
        }
    }

    /// Record what something a step reads contains.
    pub fn insert(&mut self, need: Need, digest: [u8; 32]) {
        self.read.insert(need, digest);
    }

    /// What something a step reads contains, if it was gathered.
    #[must_use]
    pub fn digest(&self, need: &Need) -> Option<[u8; 32]> {
        self.read.get(need).copied()
    }

    /// What the build generated, which the modules plan against.
    #[must_use]
    pub fn generated(&self) -> &Generated {
        &self.generated
    }

    /// How many things steps read were gathered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.read.len()
    }

    /// Whether anything a step reads was gathered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.read.is_empty()
    }
}

/// A circle of steps, as a message says it.
fn waiting(waits: &[(String, String, String)]) -> String {
    waits
        .iter()
        .map(|(step, earlier, because)| format!("{step} waits for {earlier}, because {because}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Where the configuration asked for a step, as the part of a message that
/// says so -- or nothing, for work every image gets.
pub(crate) fn declared_as(declared: Option<&Declared>) -> String {
    declared.map_or_else(String::new, |declared| format!(", declared as {declared}"))
}

/// Read everything the plan's steps say they read, and digest it.
///
/// Asks every module what it would do — which is pure — collects the
/// [`Need`]s those steps declare, and reads each one **once**, however many
/// steps name it.
///
/// # Errors
///
/// [`Error::Unreadable`], naming the path as the configuration wrote it. The
/// check step resolves every path a configuration names, so a failure here is
/// almost always a file that moved since.
pub fn gather(
    config: &Config,
    registry: &Registry,
    sources: &Sources,
    generated: &Generated,
) -> Result<Auxiliary, Error> {
    // Each need with where the first step that names it was asked for, so
    // that a file that cannot be read is pointed at in the configuration.
    let mut wanted: BTreeMap<Need, Option<Declared>> = BTreeMap::new();
    for module in registry.ordered()? {
        for step in module.steps(config, generated)? {
            for need in step.needs {
                wanted.entry(need).or_insert_with(|| step.declared.clone());
            }
        }
    }

    let mut out = Auxiliary::generating(generated.clone());
    for (need, declared) in wanted {
        let digest = fingerprint(sources, &need).map_err(|source| Error::Unreadable {
            name: need.name.clone(),
            declared,
            source: Box::new(source),
        })?;
        out.insert(need, digest);
    }
    Ok(out)
}

/// A digest of what a need refers to.
///
/// Everything that changes what a copy of it would produce is in it — names,
/// modes, link targets and contents, each length-prefixed, so that two
/// different trees cannot produce one stream of bytes. A tree's own top
/// directory too, under the empty name nothing below it can have: its copy is
/// made with that directory's mode.
fn fingerprint(sources: &Sources, need: &Need) -> Result<[u8; 32], SourceError> {
    let mut bytes = Vec::new();
    match need.kind {
        Kind::File => fold(&mut bytes, "", &sources.read(&need.name)?),
        Kind::Tree { dot_files } => {
            fold(&mut bytes, "", &sources.tree_root(&need.name)?);
            for (relative, source) in sources.walk(&need.name, dot_files)? {
                fold(&mut bytes, &relative, &source);
            }
        }
    }
    Ok(crate::keys::digest(&bytes))
}

/// One entry of a source tree, in a form nothing else can be written as.
fn fold(out: &mut Vec<u8>, name: &str, source: &Source) {
    let mut field = |bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(bytes);
    };
    field(name.as_bytes());
    match source {
        Source::File { contents, mode } => {
            field(b"file");
            field(&mode.to_le_bytes());
            field(contents);
        }
        Source::Directory { mode } => {
            field(b"directory");
            field(&mode.to_le_bytes());
        }
        Source::Symlink { target } => {
            field(b"symlink");
            field(target.as_bytes());
        }
    }
}

/// Work out everything the build will do.
///
/// Every module is asked for its steps, and the order they run in is worked
/// out from what each reads and writes (decision 0022); the key of each is
/// then chained onto the one before it, in that order.
///
/// # Errors
///
/// [`Error`], naming the module involved.
pub fn derive(config: &Config, registry: &Registry, aux: &Auxiliary) -> Result<Plan, Error> {
    let mut candidates: Vec<(&dyn atomos_modulekit::Module, usize, Step)> = Vec::new();
    let mut seen: BTreeMap<&'static str, Vec<Vec<u8>>> = BTreeMap::new();
    // In the registry's order, which checks every `after` list names a module
    // that is there and that the lists have no circle in them.
    for module in registry.ordered()? {
        for (index, step) in module
            .steps(config, aux.generated())?
            .into_iter()
            .enumerate()
        {
            let canonical = step.canonical();
            let previous = seen.entry(module.id()).or_default();
            if previous.contains(&canonical) {
                return Err(Error::Duplicate {
                    module: module.id(),
                    summary: step.summary.clone(),
                    declared: step.declared.clone(),
                });
            }
            previous.push(canonical);
            candidates.push((module, index, step));
        }
    }

    let nodes: Vec<Node<'_>> = candidates
        .iter()
        .map(|(module, index, step)| Node {
            module: module.id(),
            index: *index,
            summary: &step.summary,
            reads: step.read_set(),
            writes: step.write_set(),
            takes_over: &step.takes_over,
            declared: step.declared.is_some(),
        })
        .collect();
    let after = |module: &str| before_in_registry(registry, module);
    let order = crate::order::order(&nodes, &after).map_err(|circle| Error::Contradiction {
        waits: circle
            .waits
            .into_iter()
            .map(|(step, earlier, because)| (step, earlier, because.to_string()))
            .collect(),
    })?;

    let mut steps = Vec::with_capacity(order.len());
    let mut key = Key::root();
    for position in order {
        let (module, _, step) = &candidates[position];
        // What a step reads is part of what it is, so a step whose sources
        // were never gathered cannot be keyed -- and a step keyed as if it
        // read nothing is the cache defect this exists to prevent.
        let mut inputs = Vec::with_capacity(step.needs.len());
        for need in &step.needs {
            let Some(digest) = aux.digest(need) else {
                return Err(Error::Ungathered {
                    module: module.id(),
                    name: need.name.clone(),
                });
            };
            inputs.push(AuxInput {
                name: need.name.clone(),
                digest,
            });
        }
        key = crate::keys::derive(key, module.cache_epoch(), step, &inputs);
        let (planned, id, summary) = (steps.len() + 1, module.id(), &step.summary);
        tracing::debug!("planned {planned}: {id} -- {summary:?}, {key}");
        steps.push(Planned {
            module: module.id(),
            step: step.clone(),
            key,
            installs: module.installs_packages(),
        });
    }
    let everything = &atomos_modulekit::Places::Everything;
    let programs = steps
        .iter()
        .filter(|planned| planned.step.write_set() == everything)
        .count();
    let count = steps.len();
    tracing::info!("the plan: {count} step(s), {programs} of them running a program");
    Ok(Plan { steps })
}

/// Every module a module's `after` list names, and every module those name in
/// theirs: a module with no steps of its own does not break the chain.
fn before_in_registry(
    registry: &Registry,
    module: &str,
) -> std::collections::BTreeSet<&'static str> {
    let mut found = std::collections::BTreeSet::new();
    let mut asking: Vec<&str> = vec![module];
    while let Some(next) = asking.pop() {
        for &earlier in registry.get(next).map_or(&[][..], |module| module.after()) {
            if found.insert(earlier) {
                asking.push(earlier);
            }
        }
    }
    found
}

/// The steps one module contributes.
#[must_use]
pub fn steps_of<'a>(plan: &'a Plan, module: &str) -> Vec<&'a Planned> {
    plan.steps
        .iter()
        .filter(|planned| planned.module == module)
        .collect()
}
