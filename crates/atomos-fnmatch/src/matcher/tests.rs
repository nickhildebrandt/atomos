// SPDX-License-Identifier: Apache-2.0

//! The matcher's steps against their bound; its answers are the
//! integration tests' (`tests/answered.rs`, `tests/glibc.rs`).

use proptest::prelude::{prop, prop_assert, proptest};

use super::Matcher;
use crate::Flags;

/// How many steps matching `name` against `pattern` takes.
fn steps(pattern: &str, name: &str, flags: Flags) -> (bool, usize) {
    let mut matcher = Matcher::new(pattern, name);
    let answer = matcher.matched(flags);
    (answer, matcher.steps())
}

/// Verifies: REQ-FORMAT-270. Technique: boundary. Oracle: specification
/// (a step for each pair of the pattern's and the name's characters at
/// most, where a backtracking matcher takes one for each way of placing
/// the stars: here some 10^12).
#[test]
fn many_stars_against_a_long_name_take_a_step_for_each_pair_at_most() {
    let pattern = format!("{}b", "a*".repeat(12));
    let name = "a".repeat(400);
    for flags in [Flags::NONE, Flags::PATHNAME | Flags::PERIOD] {
        let (matched, taken) = steps(&pattern, &name, flags);
        assert!(!matched);
        assert!(
            taken <= (pattern.len() + 1) * (name.len() + 1),
            "{taken} steps"
        );
    }
    let (matched, _) = steps(&pattern, &format!("{name}b"), Flags::NONE);
    assert!(matched);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-FORMAT-270. Technique: property over patterns of
    /// every character the reading knows, and names. Oracle: invariant
    /// (the steps are bounded by the product of the lengths, the pattern's
    /// squared: a set no `]` closes is read to the pattern's end each time
    /// it is met, as glibc reads it).
    #[test]
    fn a_match_takes_steps_bounded_by_the_lengths(
        pattern in "[ab./*?\\\\\\[\\]!^:=-]{0,24}",
        name in "[ab./\\\\\\[\\]:=-]{0,24}",
        flags in prop::sample::select(vec![
            Flags::NONE,
            Flags::PATHNAME,
            Flags::NOESCAPE,
            Flags::PERIOD,
            Flags::PATHNAME | Flags::NOESCAPE | Flags::PERIOD,
        ]),
    ) {
        let (_, taken) = steps(&pattern, &name, flags);
        let (m, n) = (pattern.len() + 1, name.len() + 1);
        prop_assert!(taken <= 4 * m * m * n, "{} steps", taken);
    }
}
