// SPDX-License-Identifier: Apache-2.0

//! The set of modules a build may use.
//!
//! A registry is handed to the engine rather than discovered by it: a build
//! that could pick up whatever happens to be linked in is a build whose
//! contents depend on the binary rather than on the configuration.
//!
//! This crate knows no concrete module (§5). It knows how to hold them, how to
//! refuse two under one name, and how to put them in an order — and nothing
//! about what any of them does.

use std::collections::{BTreeMap, BTreeSet};

use crate::module::Module;

/// The modules available to a build.
#[derive(Default)]
pub struct Registry {
    modules: BTreeMap<&'static str, Box<dyn Module>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A module is code and has nothing to print; the useful thing is which
        // ones are there.
        formatter
            .debug_struct("Registry")
            .field("modules", &self.modules.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Why a registry cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Two modules under one name.
    #[error("two modules are registered as {0:?}; one of them would never be reached")]
    Duplicate(&'static str),

    /// A module wants to come after one that is not there.
    #[error(
        "module {module:?} declares that it comes after {missing:?}, which is not registered. \
         Either that module belongs in the build or the declaration is stale"
    )]
    MissingPredecessor {
        /// The module that declared it.
        module: &'static str,
        /// What it named.
        missing: &'static str,
    },

    /// The declared order cannot be satisfied.
    #[error(
        "the modules {0} each come after another of them, so there is no order that satisfies \
         all of them. One of the declarations is wrong"
    )]
    Cycle(String),
}

impl Registry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a module.
    ///
    /// # Errors
    ///
    /// [`Error::Duplicate`] if the name is taken. Silently replacing would
    /// leave a build running code nobody asked for.
    pub fn add(&mut self, module: Box<dyn Module>) -> Result<(), Error> {
        let id = module.id();
        if self.modules.contains_key(id) {
            return Err(Error::Duplicate(id));
        }
        self.modules.insert(id, module);
        Ok(())
    }

    /// The module registered under a name.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&dyn Module> {
        self.modules.get(id).map(AsRef::as_ref)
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
    /// leave a choice, the name decides — so the order is the same on every
    /// machine and in every run, which is what makes a plan comparable (§13).
    ///
    /// # Errors
    ///
    /// [`Error::MissingPredecessor`] or [`Error::Cycle`], naming what is
    /// involved rather than reporting that sorting failed.
    pub fn ordered(&self) -> Result<Vec<&dyn Module>, Error> {
        for module in self.modules.values() {
            for predecessor in module.after() {
                if !self.modules.contains_key(predecessor) {
                    return Err(Error::MissingPredecessor {
                        module: module.id(),
                        missing: predecessor,
                    });
                }
            }
        }

        let mut placed: BTreeSet<&'static str> = BTreeSet::new();
        let mut out: Vec<&dyn Module> = Vec::with_capacity(self.modules.len());

        // Repeatedly take every module whose predecessors are all placed. The
        // candidates are visited in name order, so a round places them in a
        // fixed sequence and the result does not depend on the map's shape.
        while out.len() < self.modules.len() {
            let ready: Vec<&'static str> = self
                .modules
                .values()
                .filter(|module| !placed.contains(module.id()))
                .filter(|module| module.after().iter().all(|name| placed.contains(name)))
                .map(|module| module.id())
                .collect();

            if ready.is_empty() {
                return Err(Error::Cycle(self.on_a_cycle(&placed).join(", ")));
            }
            for id in ready {
                placed.insert(id);
                out.push(self.modules[id].as_ref());
            }
        }
        Ok(out)
    }

    /// Of the modules not yet placed, the ones on a cycle.
    ///
    /// Not every one of them: a module waiting only because it comes after a
    /// cycle is not part of it, and naming it sends somebody looking in the
    /// wrong place. So what no other waiting module waits for is taken away,
    /// until nothing more is -- and what is left waits for itself.
    fn on_a_cycle(&self, placed: &BTreeSet<&'static str>) -> Vec<&'static str> {
        let mut stuck: BTreeSet<&'static str> = self
            .modules
            .keys()
            .filter(|id| !placed.contains(*id))
            .copied()
            .collect();
        loop {
            let waited_for: BTreeSet<&'static str> = stuck
                .iter()
                .flat_map(|id| self.modules[id].after().iter().copied())
                .filter(|name| stuck.contains(name))
                .collect();
            let before = stuck.len();
            stuck.retain(|id| waited_for.contains(id));
            if stuck.len() == before {
                return stuck.into_iter().collect();
            }
        }
    }
}
