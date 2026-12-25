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
//! or, where a test runs more or fewer cases than its tier,
//! `#![proptest_config(atomos_testkit::properties::with_cases(n, why))]`,
//! which takes the reason with the count. The tier's count is the testkit's to read, from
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

use proptest::test_runner::{Config, FileFailurePersistence};

/// The extension of the file that keeps a test's failing cases, beside
/// the test's own file: `search.rs` keeps them in
/// `search.proptest-regressions`.
pub const EXTENSION: &str = "proptest-regressions";

/// Where every property test keeps its failing cases: beside its own file,
/// as `<file>.`[`EXTENSION`].
pub const PERSISTENCE: FileFailurePersistence = FileFailurePersistence::WithSource(EXTENSION);

/// The variable a run of the CI names its tier's case count in (§5d rule
/// 34), which `ci/legacy.sh` exports: the testkit's, not proptest's own
/// `PROPTEST_CASES`, which proptest lays over every block's configuration
/// and so over a test's own count too.
pub const TIER_CASES: &str = "ATOMOS_PROPTEST_CASES";

/// The configuration of a property test that runs its tier's case count --
/// [`TIER_CASES`] where the run names one, proptest's own otherwise -- its
/// failing cases kept at [`PERSISTENCE`].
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
/// than its tier's, whatever the tier, and says `why` it runs that many
/// (§5d rule 34): [`configuration`] otherwise. The reason is an argument,
/// not a comment beside the count, so that no count is written without one.
///
/// This is the one place that sets a test's case count: proptest's own way
/// to, `Config::with_cases`, is refused everywhere else by its row of the
/// owner table, `ci/owners.tsv` (Clippy's `disallowed-methods`).
///
/// # Panics
///
/// Where `why` is empty or only whitespace: a test's own case count needs
/// its reason; and where `cases` is none: a property test of no case proves
/// nothing.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "the one way a test sets its own case count, with its reason (§5d rule 34)"
)]
pub fn with_cases(cases: u32, why: &'static str) -> Config {
    assert!(
        cases > 0,
        "a property test of no case proves nothing: `{why}` (CONTRIBUTING.md §5d rule 34)"
    );
    assert!(
        !why.trim().is_empty(),
        "a test's own case count, {cases}, needs its reason (CONTRIBUTING.md §5d rule 34)"
    );
    kept(Config::with_cases(cases))
}

/// [`configuration`], with the tier's count as `variable` says it.
fn tiered(variable: impl Fn(&str) -> Option<String>) -> Config {
    let mut configuration = Config::default();
    if let Some(named) = variable(TIER_CASES) {
        configuration.cases = named.trim().parse().unwrap_or_else(|_| {
            panic!("{TIER_CASES}={named:?} is no count of cases: a whole number, as 256")
        });
    }
    kept(configuration)
}

/// `configuration` with its failing cases kept at [`PERSISTENCE`].
fn kept(mut configuration: Config) -> Config {
    configuration.failure_persistence = Some(Box::new(PERSISTENCE));
    configuration
}

#[cfg(test)]
mod tests {
    use proptest::test_runner::{Config, FailurePersistence};

    use super::{EXTENSION, PERSISTENCE, TIER_CASES};

    /// Whether `configuration` keeps its failing cases at the one place.
    fn kept_beside_the_test(configuration: &Config) -> bool {
        configuration
            .failure_persistence
            .as_deref()
            .is_some_and(|persistence| persistence == &PERSISTENCE as &dyn FailurePersistence)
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

    /// Verifies: REQ-CI-593 (§5d rules 34 and 51). Technique: partition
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
        let counted = super::with_cases(3, "a reason of the test's own");
        assert!(kept_beside_the_test(&counted), "{counted:?}");
        assert_eq!(unkept(counted).cases, 3);
        assert_eq!(EXTENSION, "proptest-regressions");
        assert!(kept_beside_the_test(&super::configuration()));
    }

    /// Verifies: REQ-CI-593 (§5d rule 34). Technique: error guessing (a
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

    /// Verifies: REQ-CI-643. Technique: boundary. Oracle: reference.
    ///
    /// A count given with its reason -- the least, one, a few dozen, and
    /// the most a `u32` holds -- is the configuration's case count, and
    /// every other field is what proptest's own default configuration
    /// holds: the oracle is proptest's `Config::default()`, the tier's.
    #[test]
    fn a_count_given_with_its_reason_is_the_configuration_s_and_nothing_else() {
        for count in [1, 24, u32::MAX] {
            let mut given = unkept(super::with_cases(count, "a reason of the test's own"));
            assert_eq!(given.cases, count);
            given.cases = Config::default().cases;
            assert_eq!(
                given,
                unkept(Config::default()),
                "beside the count of {count}"
            );
        }
    }

    /// Verifies: REQ-CI-643. Technique: partition. Oracle: specification.
    ///
    /// The blank reasons' class, its empty member: a count without its
    /// reason fails the test that gives it, saying so (rule 34).
    #[test]
    #[should_panic(expected = "a test's own case count, 64, needs its reason")]
    fn a_count_given_with_an_empty_reason_fails_the_test() {
        let _ = super::with_cases(64, "");
    }

    /// Verifies: REQ-CI-643. Technique: partition. Oracle: specification.
    ///
    /// The blank reasons' class, its member of whitespace alone: spaces say
    /// no more than nothing, and fail as the empty reason does (rule 34).
    #[test]
    #[should_panic(expected = "a test's own case count, 64, needs its reason")]
    fn a_count_given_with_a_reason_of_whitespace_alone_fails_the_test() {
        let _ = super::with_cases(64, "   ");
    }

    /// Verifies: REQ-CI-643. Technique: boundary. Oracle: specification.
    ///
    /// Below the least count a test may give, one: a property test of no
    /// case proves nothing, and fails the test that gives it, saying so.
    #[test]
    #[should_panic(expected = "a property test of no case proves nothing")]
    fn a_count_of_no_case_fails_the_test() {
        let _ = super::with_cases(0, "a reason of the test's own");
    }
}
