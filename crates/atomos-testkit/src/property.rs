// SPDX-License-Identifier: Apache-2.0

//! How many cases a property test runs: its tier's count, which proptest
//! reads from `PROPTEST_CASES`, unless the test sets its own through
//! [`cases`], which takes the count together with the reason for it
//! (CONTRIBUTING.md §5d rule 34).
//!
//! A test departs from its tier's count for a reason of its own: a case
//! that starts a program or writes a disk is dear, and a few dozen show
//! the law; a case read in memory is cheap, and more of them reach more of
//! a reader. The reason is an argument, not a comment beside the count, so
//! no count is written without one, and a blank reason fails the test that
//! gives it. Everything else in the configuration is the tier's.
//!
//! This is the one place that sets a test's case count: proptest's own way
//! to, `Config::with_cases`, is refused everywhere else by its row of the
//! owner table, `ci/owners.tsv` (Clippy's `disallowed-methods`).

use proptest::test_runner::Config;

/// The tier's configuration, `count` cases in it in place of the tier's
/// count, for a property test that says `why` it runs that many: for
/// `#![proptest_config(...)]` inside `proptest!`, or a `TestRunner` of the
/// test's own.
///
/// # Panics
///
/// Where `why` is empty or only whitespace: a test's own case count needs
/// its reason; and where `count` is none: a property test of no case
/// proves nothing.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "the one way a test sets its own case count, with its reason (§5d rule 34)"
)]
pub fn cases(count: u32, why: &'static str) -> Config {
    assert!(
        count > 0,
        "a property test of no case proves nothing: `{why}` (CONTRIBUTING.md §5d rule 34)"
    );
    assert!(
        !why.trim().is_empty(),
        "a test's own case count, {count}, needs its reason (CONTRIBUTING.md §5d rule 34)"
    );
    Config::with_cases(count)
}

#[cfg(test)]
mod tests {
    use proptest::test_runner::Config;

    use super::cases;

    /// Verifies: REQ-CI-643. Technique: boundary. Oracle: reference.
    ///
    /// A count given with its reason -- the least, one, a few dozen, and
    /// the most a `u32` holds -- is the configuration's case count, and
    /// every other field is what proptest's own default configuration
    /// holds: the oracle is proptest's `Config::default()`, the tier's.
    #[test]
    fn a_count_given_with_its_reason_is_the_configuration_s_and_nothing_else() {
        for count in [1, 24, u32::MAX] {
            let mut given = cases(count, "a reason of the test's own");
            assert_eq!(given.cases, count);
            given.cases = Config::default().cases;
            assert_eq!(given, Config::default(), "beside the count of {count}");
        }
    }

    /// Verifies: REQ-CI-643. Technique: partition. Oracle: specification.
    ///
    /// The blank reasons' class, its empty member: a count without its
    /// reason fails the test that gives it, saying so (rule 34).
    #[test]
    #[should_panic(expected = "a test's own case count, 64, needs its reason")]
    fn a_count_given_with_an_empty_reason_fails_the_test() {
        let _ = cases(64, "");
    }

    /// Verifies: REQ-CI-643. Technique: partition. Oracle: specification.
    ///
    /// The blank reasons' class, its member of whitespace alone: spaces say
    /// no more than nothing, and fail as the empty reason does (rule 34).
    #[test]
    #[should_panic(expected = "a test's own case count, 64, needs its reason")]
    fn a_count_given_with_a_reason_of_whitespace_alone_fails_the_test() {
        let _ = cases(64, "   ");
    }

    /// Verifies: REQ-CI-643. Technique: boundary. Oracle: specification.
    ///
    /// Below the least count a test may give, one: a property test of no
    /// case proves nothing, and fails the test that gives it, saying so.
    #[test]
    #[should_panic(expected = "a property test of no case proves nothing")]
    fn a_count_of_no_case_fails_the_test() {
        let _ = cases(0, "a reason of the test's own");
    }
}
