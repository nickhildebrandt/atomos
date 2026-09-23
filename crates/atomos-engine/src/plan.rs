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
}

/// Auxiliary inputs, by the step summary they belong to.
///
/// Gathered by the caller, because reading files is the caller's business and
/// not the planner's: a planner that opened files could not be run against a
/// configuration whose files are somewhere else, which is exactly what
/// `atomos validate` on another machine does.
pub type Auxiliary = BTreeMap<String, Vec<AuxInput>>;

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

            let inputs = aux.get(&step.summary).map_or(&[][..], Vec::as_slice);
            key = crate::keys::derive(key, module.cache_epoch(), &step, inputs);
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
