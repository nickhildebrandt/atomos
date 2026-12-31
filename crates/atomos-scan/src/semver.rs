// SPDX-License-Identifier: Apache-2.0

//! The order of Semantic Versioning 2.0.0 (`https://semver.org/`, its
//! precedence, paragraph 11): the order crates.io's versions are in, and
//! Go's modules' -- written by OSV without Go's leading `v` -- and the one
//! OSV's `SEMVER` ranges -- and its `ECOSYSTEM` ranges of `crates.io`,
//! whose versions are cargo's, semantic ones -- are evaluated by.
//!
//! A version is compared by its core, `major.minor.patch`, each a number;
//! then a version with a pre-release (`-rc.1`) comes before the same core
//! without, and two pre-releases by their dot-separated identifiers, one at
//! a time -- numbers by value, others in ASCII order, a number before any
//! other -- the shorter first where one is the start of the other. Build
//! metadata (`+...`) takes no part.
//!
//! **Read as OSV's records write it, not only as the specification
//! does.** A feed is no proof of form: OSV's archive of `crates.io` names a
//! version `0.65` -- two numbers -- and RustSec writes `0.0.0-0`, the first
//! version there is, as a range's start. So every text has a place: a core
//! of fewer than three numbers is completed by noughts (`0.65` is
//! `0.65.0`), a number is compared by its digits, however many (no number
//! overflows), and an identifier of the core that is no number is compared
//! as a pre-release's is. For every version the specification admits, the
//! order is the specification's; for the rest, a total order all the same:
//! never a panic, never two answers.

use std::cmp::Ordering;

/// How the version `one` stands against `other` in SemVer's precedence.
#[must_use]
pub fn order(one: &str, other: &str) -> Ordering {
    let (one_core, one_release) = parts(one);
    let (other_core, other_release) = parts(other);
    // The core, its missing identifiers noughts.
    for at in 0..one_core.len().max(other_core.len()) {
        let ordered = identifier(
            one_core.get(at).copied().unwrap_or("0"),
            other_core.get(at).copied().unwrap_or("0"),
        );
        if ordered.is_ne() {
            return ordered;
        }
    }
    match (one_release, other_release) {
        (None, None) => Ordering::Equal,
        // A pre-release comes before its release.
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(one), Some(other)) => {
            let mut one = one.split('.');
            let mut other = other.split('.');
            loop {
                match (one.next(), other.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(one), Some(other)) => {
                        let ordered = identifier(one, other);
                        if ordered.is_ne() {
                            return ordered;
                        }
                    }
                }
            }
        }
    }
}

/// `version`'s core, by its identifiers, and its pre-release, where it
/// names one: its build metadata cut off at the first `+`, its pre-release
/// at the first `-`.
fn parts(version: &str) -> (Vec<&str>, Option<&str>) {
    let version = version
        .split_once('+')
        .map_or(version, |(before, _)| before);
    let (core, release) = match version.split_once('-') {
        Some((core, release)) => (core, Some(release)),
        None => (version, None),
    };
    (core.split('.').collect(), release)
}

/// How the identifier `one` stands against `other`: numbers by value --
/// their digits, leading noughts aside, the longer the larger -- others in
/// ASCII order, and a number before any other.
fn identifier(one: &str, other: &str) -> Ordering {
    let number = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match (number(one), number(other)) {
        (true, true) => {
            let one = one.trim_start_matches('0');
            let other = other.trim_start_matches('0');
            one.len().cmp(&other.len()).then_with(|| one.cmp(other))
        }
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => one.cmp(other),
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use proptest::prelude::{any, prop_assert_eq, proptest};
    use proptest::string::string_regex;

    use super::order;

    #[test]
    fn the_specifications_own_examples_are_in_its_order() {
        // Requirement: OSV's SEMVER ranges are evaluated in SemVer 2.0.0's
        // precedence. Technique: the examples of the specification's
        // paragraph 11, each pair of them. Oracle: the order the
        // specification lists them in.
        let listed = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "2.0.0",
            "2.1.0",
            "2.1.1",
        ];
        for (at, one) in listed.iter().enumerate() {
            for (other_at, other) in listed.iter().enumerate() {
                assert_eq!(order(one, other), at.cmp(&other_at), "{one} {other}");
            }
        }
    }

    #[test]
    fn build_metadata_takes_no_part_and_numbers_are_compared_by_value() {
        for (one, other, expected) in [
            // Paragraph 10: build metadata is no part of precedence.
            ("1.0.0+20130313144700", "1.0.0", Ordering::Equal),
            ("1.0.0-beta+exp.sha.5114f85", "1.0.0-beta", Ordering::Equal),
            // A hyphen within build metadata names no pre-release.
            ("1.0.0+build-1", "1.0.0", Ordering::Equal),
            // By value, not by text.
            ("1.10.0", "1.9.0", Ordering::Greater),
            ("0.2.191", "0.2.20", Ordering::Greater),
            // Larger than any machine word, compared all the same.
            (
                "1.0.0-123456789012345678901234567890",
                "1.0.0-123456789012345678901234567891",
                Ordering::Less,
            ),
            ("99999999999999999999999.0.0", "1.0.0", Ordering::Greater),
            // Leading noughts, which the specification refuses, are the
            // number they spell.
            ("1.01.0", "1.1.0", Ordering::Equal),
        ] {
            assert_eq!(order(one, other), expected, "{one} {other}");
            assert_eq!(order(other, one), expected.reverse(), "{other} {one}");
        }
    }

    #[test]
    fn what_osv_writes_beyond_the_specification_has_its_place() {
        // Technique: the versions of OSV's archive of crates.io of
        // 2026-12-22 that are no SemVer, and RustSec's first version.
        // Oracle: the specification's order of the version completed by
        // noughts.
        for (one, other, expected) in [
            // RUSTSEC-2022-0042's start, before every release.
            ("0.0.0-0", "0.0.0", Ordering::Less),
            ("0.0.0-0", "0.0.1-alpha", Ordering::Less),
            // RUSTSEC-2020-0144's fix: before 0.10.1 and its pre-releases.
            ("0.10.1-0", "0.10.1-alpha", Ordering::Less),
            ("0.10.1-0", "0.10.0", Ordering::Greater),
            // Two numbers, as OSV names a version of `0.65`'s.
            ("0.65", "0.65.0", Ordering::Equal),
            ("0.65", "0.64.9", Ordering::Greater),
            ("1", "1.0.0", Ordering::Equal),
            // More than three numbers: the fourth counts.
            ("1.0.0.1", "1.0.0", Ordering::Greater),
            // A core that is no number comes after one that is.
            ("1.x.0", "1.9.0", Ordering::Greater),
            ("", "0.0.0", Ordering::Greater),
        ] {
            assert_eq!(order(one, other), expected, "{one} {other}");
            assert_eq!(order(other, one), expected.reverse(), "{other} {one}");
        }
    }

    /// A version as the specification writes one, of small numbers and a
    /// pre-release of up to three identifiers, often of numbers.
    fn version() -> impl proptest::strategy::Strategy<Value = String> {
        string_regex("(0|[1-3])\\.(0|[1-3])\\.(0|[1-3])(-((0|[1-9])|[a-c]{1,2})(\\.((0|[1-9])|[a-c]{1,2})){0,2})?")
            .expect("a pattern")
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_order_is_total_antisymmetric_and_transitive(
            one in version(), other in version(), third in version()
        ) {
            // Requirement: a range's events sort and a version is placed
            // in them by one order (OSV's evaluation sorts its events).
            // Technique: the laws of a total order. Oracle: the laws.
            prop_assert_eq!(order(&one, &other), order(&other, &one).reverse());
            prop_assert_eq!(order(&one, &one), Ordering::Equal);
            if order(&one, &other).is_le() && order(&other, &third).is_le() {
                prop_assert_eq!(order(&one, &third).is_le(), true);
            }
        }

        #[test]
        fn a_release_is_ordered_as_its_three_numbers_are(
            one in any::<[u64; 3]>(), other in any::<[u64; 3]>()
        ) {
            // Oracle: Rust's order of the numbers, as tuples.
            let written = |numbers: [u64; 3]| format!("{}.{}.{}", numbers[0], numbers[1], numbers[2]);
            prop_assert_eq!(order(&written(one), &written(other)), one.cmp(&other));
        }

        #[test]
        fn any_two_texts_are_ordered_both_ways_alike(one in any::<String>(), other in any::<String>()) {
            prop_assert_eq!(order(&one, &other), order(&other, &one).reverse());
        }
    }
}
