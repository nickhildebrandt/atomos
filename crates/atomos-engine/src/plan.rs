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

use std::collections::BTreeMap;

use atomos_config::Config;
use atomos_modulekit::sources::{Kind, Need, Source, SourceError, Sources};
use atomos_modulekit::{Module, Registry, Step};

use crate::keys::{AuxInput, Key};

/// One step, with everything decided about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// What to do.
    pub step: Step,
    /// The module that will do it.
    pub module: &'static str,
    /// Where its result is stored.
    pub key: Key,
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
    #[error("planning: {0}")]
    Registry(#[from] atomos_modulekit::registry::Error),

    /// A module cannot serve this configuration.
    #[error("planning: {0}")]
    Module(#[from] atomos_modulekit::module::Error),

    /// Two steps that are the same work under the same name.
    ///
    /// Not an error about the cache — an error about the plan. Two identical
    /// steps mean the second does nothing, and a build that silently does
    /// nothing twice is one whose log does not describe it (§6a).
    #[error(
        "planning: {module} asks for the same work twice: {summary:?}. \
         The second would do nothing, and a plan that lists it says otherwise"
    )]
    Duplicate {
        /// Which module.
        module: &'static str,
        /// What it asked for twice.
        summary: String,
    },

    /// Something a step says it reads could not be read.
    #[error("planning: {name:?}, which a step reads: {source}")]
    Unreadable {
        /// The path as the configuration wrote it.
        name: String,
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
        "planning: {module} reads {name:?} and nothing gathered it. The plan and the sources it          was derived from do not match"
    )]
    Ungathered {
        /// Which module.
        module: &'static str,
        /// What it says it reads.
        name: String,
    },
}

/// What the things steps read contain, by the name the step declared.
///
/// Gathered by the caller with [`gather`], because reading files is the
/// caller's business and not the planner's: [`derive()`] takes this map and
/// touches no filesystem, so the same configuration and the same map produce
/// the same plan anywhere (§13).
pub type Auxiliary = BTreeMap<String, [u8; 32]>;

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
pub fn gather(config: &Config, registry: &Registry, sources: &Sources) -> Result<Auxiliary, Error> {
    let mut wanted: BTreeMap<String, Need> = BTreeMap::new();
    for module in registry.ordered()? {
        for step in module.steps(config)? {
            for need in step.needs {
                wanted.insert(need.name.clone(), need);
            }
        }
    }

    let mut out = Auxiliary::new();
    for (name, need) in wanted {
        let digest = fingerprint(sources, &need).map_err(|source| Error::Unreadable {
            name: name.clone(),
            source: Box::new(source),
        })?;
        out.insert(name, digest);
    }
    Ok(out)
}

/// A digest of what a need refers to.
///
/// Everything that changes what a copy of it would produce is in it — names,
/// modes, link targets and contents, each length-prefixed, so that two
/// different trees cannot produce one stream of bytes.
fn fingerprint(sources: &Sources, need: &Need) -> Result<[u8; 32], SourceError> {
    let mut bytes = Vec::new();
    match need.kind {
        Kind::File => fold(&mut bytes, "", &sources.read(&need.name)?),
        Kind::Tree { dot_files } => {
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
/// # Errors
///
/// [`Error`], naming the module involved.
pub fn derive(config: &Config, registry: &Registry, aux: &Auxiliary) -> Result<Plan, Error> {
    let mut steps = Vec::new();
    let mut key = Key::root();
    let mut seen: BTreeMap<&'static str, Vec<Vec<u8>>> = BTreeMap::new();

    for module in registry.ordered()? {
        for step in module.steps(config)? {
            let canonical = step.canonical();
            let previous = seen.entry(module.id()).or_default();
            if previous.contains(&canonical) {
                return Err(Error::Duplicate {
                    module: module.id(),
                    summary: step.summary.clone(),
                });
            }
            previous.push(canonical);

            // What a step reads is part of what it is, so a step whose
            // sources were never gathered cannot be keyed -- and a step keyed
            // as if it read nothing is the cache defect this exists to
            // prevent.
            let mut inputs = Vec::with_capacity(step.needs.len());
            for need in &step.needs {
                let Some(digest) = aux.get(&need.name) else {
                    return Err(Error::Ungathered {
                        module: module.id(),
                        name: need.name.clone(),
                    });
                };
                inputs.push(AuxInput {
                    name: need.name.clone(),
                    digest: *digest,
                });
            }
            key = crate::keys::derive(key, module.cache_epoch(), &step, &inputs);
            steps.push(Planned {
                module: module.id(),
                step,
                key,
            });
        }
    }
    Ok(Plan { steps })
}

/// Which modules a plan uses, in the order they first appear.
///
/// For the build log and for `atomos validate`, where the useful summary of a
/// plan is not its length but what it touches.
#[must_use]
pub fn modules_used(plan: &Plan) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for planned in &plan.steps {
        if !out.contains(&planned.module) {
            out.push(planned.module);
        }
    }
    out
}

/// The steps one module contributes.
#[must_use]
pub fn steps_of<'a>(plan: &'a Plan, module: &str) -> Vec<&'a Planned> {
    plan.steps
        .iter()
        .filter(|planned| planned.module == module)
        .collect()
}

/// Whether a module contributed anything, without walking the plan twice.
#[must_use]
pub fn uses(plan: &Plan, module: &dyn Module) -> bool {
    plan.steps
        .iter()
        .any(|planned| planned.module == module.id())
}
