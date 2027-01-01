// SPDX-License-Identifier: Apache-2.0

//! The configuration every property test runs by (CONTRIBUTING.md §5d
//! rules 34 and 51): its tier's case count, and its failing cases kept
//! beside the test that finds them again.
//!
//! A block of `proptest!` opens with it, the one way:
//!
//! ```text
//! proptest! {
//!     #![proptest_config(atomos_testkit::properties::configuration())]
//!     ...
//! }
//! ```
//!
//! or, where a test runs more or fewer cases than its tier and says why on
//! the line above, `#![proptest_config(atomos_testkit::properties::
//! with_cases(n))]`. The tier's count is the testkit's to read, from
//! [`TIER_CASES`], so that a test's own count holds in every run.
//!
//! ## Where a failing case is kept
//!
//! proptest keeps the seed of each case it found failing, shrunk, in a
//! file it reads again before any new case, so that every later run tries
//! that case first. Its default place, `SourceParallel`, is a directory
//! beside the `src/` above the test's file, found by a `lib.rs` or a
//! `main.rs` there; a test under a crate's `tests/` has neither above it,
//! so proptest says "failed to find lib.rs or main.rs" at every failure
//! and keeps the case beside the test after all (83 times in 34 gate logs,
//! archreview-r27 R27-2, 2026-12-23). [`PERSISTENCE`] names that place
//! for every test, `src/` and `tests/` alike: `<file>.`[`EXTENSION`]
//! beside the test's own `<file>.rs`, where the test finds it again, which
//! is committed with the test.
//!
//! The CI's driver names every case a run's tests added, with its file,
//! in the run's events (`atomos_ci::kept_cases`), so that a case a gate's
//! virtual machine found comes home with the run's evidence rather than
//! returning, unexplained, in another block's run.
//!
//! ## A run writes nothing into its checkout
//!
//! Where the run names a directory of its own in [`KEPT`], a case found is
//! written there instead -- at the test's file's path below it, `<kept>/
//! crates/<crate>/tests/<file>.proptest-regressions` -- and the committed
//! cases beside the test are still read and tried first ([`Persistence`]):
//! a run never writes into the tree it judges (archreview-r104 R104-4: a
//! case kept in the release VM's checkout made its next check refuse the
//! tree as dirty, and that red was named the change's). The driver hands
//! every job its run's directory for it and reads it at the run's end, so
//! that the case still comes home to be committed with its mend. A
//! person's run names none, and the case lies beside the test, to commit.
//! proptest's own `PROPTEST_DISABLE_FAILURE_PERSISTENCE` serves neither:
//! it turns off the reading of the committed cases with the writing.

use std::any::Any;
use std::fmt::Debug;
use std::path::{Path, PathBuf};

use proptest::test_runner::{Config, FailurePersistence, FileFailurePersistence, PersistedSeed};

/// The extension of the file that keeps a test's failing cases, beside
/// the test's own file: `search.rs` keeps them in
/// `search.proptest-regressions`.
pub const EXTENSION: &str = "proptest-regressions";

/// Where every property test keeps its failing cases: beside its own file,
/// as `<file>.`[`EXTENSION`].
pub const PERSISTENCE: FileFailurePersistence = FileFailurePersistence::WithSource(EXTENSION);

/// The variable a run of the CI names the directory in where a case its
/// property tests find is kept, never beside the test in its checkout
/// ([`Persistence`]): the driver's, which hands it to every job
/// (`atomos_ci::inputs::KEPT_CASES`).
pub const KEPT: &str = "ATOMOS_PROPTEST_KEPT";

/// Where a property test's failing cases are read and kept: read beside
/// the test ([`PERSISTENCE`]), and kept there too -- or, where a run names
/// a directory in [`KEPT`], at the test's file's path below it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Persistence {
    /// The run's directory for the cases its tests find; none for a
    /// person's run, whose cases lie beside the test.
    pub kept: Option<PathBuf>,
}

impl Persistence {
    /// The persistence a run's variables name, as `variable` says them.
    #[must_use]
    pub fn named(variable: impl Fn(&str) -> Option<String>) -> Self {
        Self {
            kept: variable(KEPT)
                .filter(|kept| !kept.trim().is_empty())
                .map(PathBuf::from),
        }
    }

    /// The file below `kept` a case found by the test of `source` is kept
    /// in: the test's file's path, its extension [`EXTENSION`].
    #[must_use]
    pub fn kept_at(kept: &Path, source: &str) -> PathBuf {
        let relative = Path::new(source.trim_start_matches('/')).with_extension(EXTENSION);
        kept.join(relative)
    }
}

impl FailurePersistence for Persistence {
    fn load_persisted_failures2(&self, source_file: Option<&'static str>) -> Vec<PersistedSeed> {
        // The committed cases beside the test, whatever the run keeps.
        PERSISTENCE.load_persisted_failures2(source_file)
    }

    fn save_persisted_failure2(
        &mut self,
        source_file: Option<&'static str>,
        seed: PersistedSeed,
        shrunken_value: &dyn Debug,
    ) {
        if let (Some(kept), Some(source)) = (&self.kept, source_file) {
            // proptest's writer, at the run's place: it names a file by a
            // path of the program's life, which the run's is not, so that
            // path is kept for it -- once a case, as a failing test ends
            // its program.
            let path: &'static str = Box::leak(
                Self::kept_at(kept, source)
                    .display()
                    .to_string()
                    .into_boxed_str(),
            );
            FileFailurePersistence::Direct(path).save_persisted_failure2(
                None,
                seed,
                shrunken_value,
            );
        } else {
            let mut beside = PERSISTENCE;
            beside.save_persisted_failure2(source_file, seed, shrunken_value);
        }
    }

    fn box_clone(&self) -> Box<dyn FailurePersistence> {
        Box::new(self.clone())
    }

    fn eq(&self, other: &dyn FailurePersistence) -> bool {
        other
            .as_any()
            .downcast_ref::<Self>()
            .is_some_and(|other| other == self)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The variable a run of the CI names its tier's case count in (§5d rule
/// 34), which `ci/legacy.sh` exports: the testkit's, not proptest's own
/// `PROPTEST_CASES`, which proptest lays over every block's configuration
/// and so over a test's own count too.
pub const TIER_CASES: &str = "ATOMOS_PROPTEST_CASES";

/// The configuration of a property test that runs its tier's case count --
/// [`TIER_CASES`] where the run names one, proptest's own otherwise -- its
/// failing cases read beside it and kept where the run names ([`KEPT`],
/// [`Persistence`]).
///
/// # Panics
///
/// Where [`TIER_CASES`] is set to no whole number: a run that asked for a
/// count is never run with another.
#[must_use]
pub fn configuration() -> Config {
    tiered(|name| std::env::var(name).ok())
}

/// The configuration of a property test that runs `cases` cases rather
/// than its tier's, which the line above its use says why (§5d rule 34),
/// whatever the tier: [`configuration`] otherwise.
#[must_use]
pub fn with_cases(cases: u32) -> Config {
    kept(Config::with_cases(cases), &|name| std::env::var(name).ok())
}

/// [`with_cases`] for a test that runs its own `TestRunner` -- a model
/// stepped through generated sequences -- rather than a `proptest!` block,
/// which names its file to proptest itself: its failing cases kept as a
/// block's are, beside `source`, its own file as `file!()` gives it, or in
/// the place the run names.
#[must_use]
pub fn with_cases_beside(cases: u32, source: &'static str) -> Config {
    beside(cases, source, &|name| std::env::var(name).ok())
}

/// [`with_cases_beside`], the run's place as `variable` says it.
fn beside(cases: u32, source: &'static str, variable: &dyn Fn(&str) -> Option<String>) -> Config {
    let mut configuration = kept(Config::with_cases(cases), variable);
    configuration.source_file = Some(source);
    configuration
}

/// [`with_cases`], its failing cases kept nowhere: a breaker's run, which
/// fails by design -- the product's model run with a fault planted -- and
/// whose failing case is no regression of the product to try again.
#[must_use]
pub fn with_cases_unkept(cases: u32) -> Config {
    let mut configuration = Config::with_cases(cases);
    configuration.failure_persistence = None;
    configuration
}

/// [`configuration`], with the tier's count and the place of its cases as
/// `variable` says them.
fn tiered(variable: impl Fn(&str) -> Option<String>) -> Config {
    let mut configuration = Config::default();
    if let Some(named) = variable(TIER_CASES) {
        configuration.cases = named.trim().parse().unwrap_or_else(|_| {
            panic!("{TIER_CASES}={named:?} is no count of cases: a whole number, as 256")
        });
    }
    kept(configuration, &variable)
}

/// `configuration` with its failing cases read beside the test and kept
/// where `variable` names ([`Persistence`]).
fn kept(mut configuration: Config, variable: &dyn Fn(&str) -> Option<String>) -> Config {
    configuration.failure_persistence = Some(Box::new(Persistence::named(variable)));
    configuration
}

#[cfg(test)]
mod tests {
    use proptest::test_runner::{Config, FailurePersistence, TestCaseError, TestRunner};

    use super::{EXTENSION, KEPT, PERSISTENCE, Persistence, TIER_CASES};

    /// Whether `configuration` reads and keeps its failing cases as
    /// `persistence` does.
    fn kept_as(configuration: &Config, persistence: &Persistence) -> bool {
        configuration
            .failure_persistence
            .as_deref()
            .is_some_and(|kept| kept == persistence as &dyn FailurePersistence)
    }

    /// Whether `configuration` keeps its failing cases beside the test: a
    /// run that names no place of its own.
    fn kept_beside_the_test(configuration: &Config) -> bool {
        kept_as(configuration, &Persistence { kept: None })
    }

    /// `configuration` but for where it keeps its failing cases.
    fn unkept(mut configuration: Config) -> Config {
        configuration.failure_persistence = None;
        configuration
    }

    /// The variables of a run that names `count` as its tier's, and nothing
    /// else.
    fn naming(count: &'static str) -> impl Fn(&str) -> Option<String> {
        move |name| (name == TIER_CASES).then(|| count.to_owned())
    }

    /// Verifies: REQ-CI-593.
    ///
    /// §5d rules 34 and 51. Technique: partition
    /// (the two ways a block is configured, a run that names its tier's
    /// count and one that does not). Oracle: specification -- proptest's
    /// own configuration, the count the tier names or the test's own, and
    /// the one place a failing case is kept.
    #[test]
    fn every_configuration_keeps_its_cases_beside_the_test_and_runs_its_count() {
        let unnamed = super::tiered(|_| None);
        assert!(kept_beside_the_test(&unnamed), "{unnamed:?}");
        assert_eq!(unkept(unnamed), unkept(Config::default()));
        let named = super::tiered(naming(" 7\n"));
        assert!(kept_beside_the_test(&named), "{named:?}");
        let mut seven = unkept(Config::default());
        seven.cases = 7;
        assert_eq!(unkept(named), seven);
        // A test's own count, whatever the tier's: the oracle is proptest's
        // own configuration of that count.
        let counted = super::with_cases(3);
        let this_run = Persistence::named(|name| std::env::var(name).ok());
        assert!(kept_as(&counted, &this_run), "{counted:?}");
        assert_eq!(unkept(counted), unkept(Config::with_cases(3)));
        assert_eq!(EXTENSION, "proptest-regressions");
        assert!(kept_as(&super::configuration(), &this_run));
        // A run that names its place keeps its cases there.
        let placed = super::tiered(|name| (name == KEPT).then(|| "/run/kept".to_owned()));
        assert!(kept_as(
            &placed,
            &Persistence {
                kept: Some("/run/kept".into())
            }
        ));
        assert!(kept_beside_the_test(&super::tiered(|name| {
            (name == KEPT).then(|| " ".to_owned())
        })));
    }

    /// A test's file in `directory`, as proptest is handed it: a name for
    /// the program's life.
    fn source_in(directory: &std::path::Path) -> &'static str {
        let source = directory.join("crates/a/tests/x.rs");
        std::fs::create_dir_all(source.parent().expect("a parent")).expect("made");
        std::fs::write(&source, "// a test\n").expect("written");
        Box::leak(source.display().to_string().into_boxed_str())
    }

    /// A property run with `persistence` as the test of `source`, failing
    /// at every case where `fails`: the first value it was given.
    fn tried(source: &'static str, persistence: Persistence, fails: bool) -> Option<u32> {
        let mut configuration = Config::with_cases(4);
        configuration.source_file = Some(source);
        configuration.failure_persistence = Some(Box::new(persistence));
        let mut runner = TestRunner::new(configuration);
        let first = std::cell::Cell::new(None);
        let ran = runner.run(&(0u32..1_000_000), |value| {
            if first.get().is_none() {
                first.set(Some(value));
            }
            if fails {
                Err(TestCaseError::fail("planted"))
            } else {
                Ok(())
            }
        });
        assert_eq!(
            ran.is_err(),
            fails,
            "the planted property fails where it fails"
        );
        first.get()
    }

    /// Verifies: archreview-r104 R104-4 (ii) and §5d rule 51 -- a case a
    /// run's property test finds is kept in the run's directory at the
    /// test's file's path, nothing written beside the test in the
    /// checkout, and the committed cases beside the test still read first;
    /// a person's run keeps it beside the test. Technique: state
    /// transition (a run that names its place, then a person's run) over a
    /// planted failing property. Oracle: proptest's persistence contract
    /// -- its runner tries every case the persistence loads before any new
    /// one -- and the file system.
    #[test]
    fn a_run_keeps_a_found_case_in_its_directory_and_reads_the_committed_first() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let source = source_in(&directory.path().join("tree"));
        let beside = std::path::Path::new(source).with_extension(EXTENSION);
        let kept = directory.path().join("run/kept");
        let found = tried(
            source,
            Persistence {
                kept: Some(kept.clone()),
            },
            true,
        );
        let at = Persistence::kept_at(&kept, source);
        assert!(at.starts_with(&kept) && at.ends_with("crates/a/tests/x.proptest-regressions"));
        let case = std::fs::read_to_string(&at).expect("the case kept in the run's directory");
        assert!(case.lines().any(|line| line.starts_with("cc ")), "{case}");
        assert!(!beside.exists(), "nothing written beside the test");
        // Committed beside the test, as its mend commits it: read first,
        // whatever the run keeps.
        std::fs::write(&beside, &case).expect("committed");
        let committed = PERSISTENCE.load_persisted_failures2(Some(source));
        assert_eq!(committed.len(), 1);
        let run = Persistence {
            kept: Some(directory.path().join("next")),
        };
        assert_eq!(run.load_persisted_failures2(Some(source)), committed);
        // The runner tries the committed case before any new one: the first
        // value it gives is the one the case was found at.
        assert_eq!(tried(source, run, false), found);
        // A person's run keeps a new case beside the test.
        std::fs::remove_file(&beside).expect("removed");
        tried(source, Persistence { kept: None }, true);
        let after = std::fs::read_to_string(&beside).expect("kept beside the test");
        assert!(after.lines().any(|line| line.starts_with("cc ")), "{after}");
        assert!(!directory.path().join("next").exists());
    }

    /// Verifies: REQ-CI-593 (§5d rule 51). Technique: partition (a model's own runner, the product's run and a breaker's). Oracle: specification. Escape: ESC-69.
    ///
    /// A run of a test's own `TestRunner` keeps its failing cases as a
    /// `proptest!` block's are: beside the file it names, or in the place
    /// the run names; a breaker's keeps none; both run the count asked.
    #[test]
    fn a_runner_s_own_run_keeps_its_cases_where_a_block_s_are_and_a_breaker_s_none() {
        let beside = super::beside(64, file!(), &|_| None);
        assert!(kept_beside_the_test(&beside), "{beside:?}");
        assert_eq!(beside.source_file, Some(file!()));
        assert_eq!(beside.cases, 64);
        let placed = super::beside(64, file!(), &|name| {
            (name == KEPT).then(|| "/run/kept".to_owned())
        });
        assert!(
            kept_as(
                &placed,
                &Persistence {
                    kept: Some("/run/kept".into())
                }
            ),
            "{placed:?}"
        );
        assert_eq!(unkept(placed), unkept(beside.clone()));
        let this_run = Persistence::named(|name| std::env::var(name).ok());
        let asked = super::with_cases_beside(64, file!());
        assert!(kept_as(&asked, &this_run), "{asked:?}");
        assert_eq!(unkept(asked), unkept(beside));
        let breaker = super::with_cases_unkept(64);
        assert!(breaker.failure_persistence.is_none(), "{breaker:?}");
        assert_eq!(breaker, unkept(Config::with_cases(64)));
    }

    /// Verifies: REQ-CI-593 (§5d rule 34), REQ-CI-593. Technique: error guessing (a
    /// count that is no number). Oracle: specification -- a run is never
    /// run with another count than the one it asked for.
    #[test]
    fn a_tier_s_count_that_is_no_number_is_refused() {
        let refused = std::panic::catch_unwind(|| super::tiered(naming("many")))
            .expect_err("no count of cases");
        let said = refused.downcast_ref::<String>().expect("a message made");
        assert_eq!(
            said,
            "ATOMOS_PROPTEST_CASES=\"many\" is no count of cases: a whole number, as 256"
        );
    }
}
