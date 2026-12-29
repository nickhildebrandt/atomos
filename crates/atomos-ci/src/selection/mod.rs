// SPDX-License-Identifier: Apache-2.0

//! The tests a change can affect, by the functions each test ran
//! (roadmap M0.614, beside M0.87): a finer selection than the
//! crates `affected` takes, measured before it is used ([`backtest`]).
//!
//! **The argument** is regression test selection's by dependencies
//! (Gligoric, Eloussi and Marinov's Ekstazi, 2015, at the granularity of
//! a function): a test whose run never entered a function cannot see a
//! change that stays inside that function's body, so long as nothing else
//! changes with it. Every test is run alone once, its counters kept apart
//! ([`measure`]), and what it ran written down as the functions whose
//! bodies hold it: the per-test function map ([`map::Map`]).
//!
//! **What stays crate-level.** A change counts as a function's alone only
//! where every line it alters, on both sides, lies in that one function's
//! body, and the function is one the map's build compiled
//! ([`change::classified`]). Everything else is taken whole, as `affected`
//! takes it -- its crate and every crate that depends on it, or the
//! crates that read a file that is no Rust: a signature, an attribute, a
//! constant, a static, a type, a macro, a function the compiler may run
//! while it builds (a `const fn`), a build script and every crate a build
//! script or a procedural macro links (whose functions run while the
//! compiler builds, where no test's counters see them), a file added,
//! taken away or no Rust, a manifest, the lock. And a file other crates
//! read as data (`affected`'s readers, M0.27) is theirs whole, even where
//! only bodies in it changed: their tests read its text, not its functions.
//!
//! **What runs whatever changed**, of the crates `affected` takes: every
//! test the map holds no whole run of -- one added since, one that ran
//! past its bound, failed to start, or ran code of a program the map does
//! not know -- and every property test, whose inputs are drawn anew in
//! each run, so that what one run ran is no bound on the next.
//!
//! **What it does not change.** The coverage stage measures the whole
//! workspace's tests as before (primitivesplan's review G1: a line only
//! an unselected test reaches would read as uncovered); QA's landing tier
//! and stage 3 run every test (decision 0059). The selection is by what
//! each test was seen to run, never by a prediction (decision 0424, point
//! 2).

pub mod backtest;
pub mod change;
pub mod map;
pub mod measure;
mod task;

use std::collections::BTreeSet;

use change::Change;
use map::Map;

pub use task::compiled_of;
pub(crate) use task::run;

/// The crates whose every test runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Crates {
    /// Every crate's.
    Every,
    /// These crates', by name.
    Named(BTreeSet<String>),
}

impl Crates {
    /// None.
    #[must_use]
    pub fn none() -> Self {
        Self::Named(BTreeSet::new())
    }

    /// Whether the crate `name` is among them.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        match self {
            Self::Every => true,
            Self::Named(names) => names.contains(name),
        }
    }

    /// These and `other` together.
    #[must_use]
    pub fn joined(self, other: Self) -> Self {
        match (self, other) {
            (Self::Named(mut names), Self::Named(more)) => {
                names.extend(more);
                Self::Named(names)
            }
            _ => Self::Every,
        }
    }
}

/// What crate-level `affected` says a set of paths reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reached {
    /// Every crate it takes: the crates the paths are in, those that read
    /// them, and every crate that depends on either -- `affected`'s whole
    /// answer.
    pub crates: Crates,
    /// Of them, those that read the paths as data -- a test's fixture, an
    /// `include_str!` -- and, where a library or a build script reads one,
    /// every crate that depends on it (`affected`'s `reads`, M0.27): no
    /// function of theirs runs what such a file holds, so no map of the
    /// functions their tests ran can leave them out.
    pub readers: Crates,
}

/// The tests a change selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    /// The crates whose every test runs: those the changes taken whole
    /// reach, as `affected` says.
    pub crates: Crates,
    /// The tests of other crates that run, by their index in the map:
    /// those that ran a function whose body alone changed, those of the
    /// crates `affected` takes that the map holds no whole run of, and
    /// those crates' property tests.
    pub tests: BTreeSet<usize>,
    /// The programs of the map's [`Map::unlisted`] that run whole: each of
    /// a crate `affected` takes.
    pub programs: BTreeSet<String>,
}

impl Selection {
    /// Whether the test of the map's index `test` runs.
    #[must_use]
    pub fn runs(&self, map: &Map, test: usize) -> bool {
        self.tests.contains(&test)
            || map
                .tests
                .get(test)
                .is_some_and(|test| self.crates.holds(&test.crate_name()))
    }
}

/// The tests `changes` select, by `map`: what `reach` -- crate-level
/// `affected`, the one rule of what a path outside a function's body
/// reaches -- says of the paths taken whole, the crates it says read a
/// path whose bodies alone changed, every test that ran a function whose
/// body alone changed, and, of the crates `reach` says of every path
/// changed, every test the map holds no whole run of, every property test,
/// and every program whose tests the map could not list. A function the
/// map does not hold as compiled is taken whole: what its tests ran, the
/// map cannot say.
///
/// The map is to be of the tree the changes are made on: what a test ran
/// in another tree is no bound on what it runs in this one
/// ([`backtest::block`] refuses a map of another tree).
#[must_use]
pub fn select(changes: &[Change], map: &Map, reach: &dyn Fn(&[String]) -> Reached) -> Selection {
    let index = map.index();
    let mut whole: Vec<String> = Vec::new();
    let mut in_bodies: Vec<String> = Vec::new();
    let mut functions: BTreeSet<usize> = BTreeSet::new();
    for change in changes {
        match change {
            Change::Whole(path) => whole.push(path.clone()),
            Change::Bodies { path, names } => {
                in_bodies.push(path.clone());
                let mut found = Vec::new();
                let known = names.iter().all(|name| {
                    let named = index.named(path, name);
                    found.extend_from_slice(named);
                    !named.is_empty()
                        && named
                            .iter()
                            .all(|&function| map.functions[function].compiled)
                });
                if known {
                    functions.extend(found);
                } else {
                    whole.push(path.clone());
                }
            }
        }
    }
    let every: Vec<String> = changes
        .iter()
        .map(|change| change.path().to_owned())
        .collect();
    let scope = reach(&every).crates;
    let crates = reach(&whole).crates.joined(reach(&in_bodies).readers);
    let tests = map
        .tests
        .iter()
        .enumerate()
        .filter(|(_, test)| {
            test.ran
                .iter()
                .any(|function| functions.contains(&(*function as usize)))
                || ((!test.whole || test.property) && scope.holds(&test.crate_name()))
        })
        .map(|(at, _)| at)
        .collect();
    let programs = map
        .unlisted
        .iter()
        .filter(|program| {
            program
                .split('/')
                .next()
                .is_some_and(|crate_name| scope.holds(crate_name))
        })
        .cloned()
        .collect();
    Selection {
        crates,
        tests,
        programs,
    }
}

#[cfg(test)]
mod tests;
