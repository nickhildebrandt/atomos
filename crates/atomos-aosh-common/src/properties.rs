// SPDX-License-Identifier: GPL-2.0-only
//! atomos's own.
//!
//! The Shell's one property-test helper, [`property`], with the seed and the
//! case count it draws by, for the tests of this crate and of atomos-aosh:
//! moved here from atomos-aosh-util word for word (03-aoshrandleaf), so that
//! rand leaves util's public surface. Its generator is rand's `SmallRng`,
//! which its signature names, so stage 2's contract/cryptography finds rand
//! in this crate's public surface rather than util's until 03-aoshu1rand
//! moves the last callers onto proptest under
//! `atomos_testkit::properties::configuration()` and removes the helper, its
//! seed, its hash and the crate's `rand` line with them.

use std::fmt::Debug;

use rand::{SeedableRng as _, rngs::SmallRng};

/// The number of cases a property test draws where `ATOMOS_PROPTEST_CASES`
/// is unset (the line's lead's ruling 3 of 2026-12-29).
const DEFAULT_CASES: u64 = 256;

/// The FNV-1a offset basis, the hash a test's name starts its seed from.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// The FNV-1a prime each byte of a test's name is multiplied in by.
const FNV_PRIME: u64 = 0x0100_0000_01b3;

/// The number of cases a property test draws: `written` (the value of
/// `ATOMOS_PROPTEST_CASES`), or [`DEFAULT_CASES`] where it is unset or no
/// number.
fn cases_from(written: Option<String>) -> u64 {
    written
        .and_then(|count| count.parse().ok())
        .unwrap_or(DEFAULT_CASES)
}

/// The seed of a property test's first case: `written` (the value of
/// `ATOMOS_PROPTEST_SEED`), or the FNV-1a hash of the test's `name`, so
/// that a run is repeated by running it again.
fn seed_from(written: Option<String>, name: &str) -> u64 {
    written
        .and_then(|seed| seed.parse().ok())
        .unwrap_or_else(|| {
            name.bytes().fold(FNV_OFFSET_BASIS, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(FNV_PRIME)
            })
        })
}

// Until 03-aoshu1rand: every caller then moves onto proptest under
// atomos_testkit::properties::configuration(), and this helper, its seed and
// its hash go, and with them rand from this crate's public surface, where
// contract/cryptography finds it until then.
/// The Shell's one property-test helper (the line's lead's ruling 8 of
/// 2026-12-29, kept here so that every crate of the Shell's tests reach
/// it): the property `holds` over cases `draw` makes, each from a
/// generator seeded by the test's seed and the case's number.
///
/// # Panics
///
/// Where `holds` refuses a case: the test fails with the case, its seed
/// and its number, which `ATOMOS_PROPTEST_SEED` and
/// `ATOMOS_PROPTEST_CASES` repeat.
pub fn property<Case: Debug>(
    name: &str,
    mut draw: impl FnMut(&mut SmallRng) -> Case,
    mut holds: impl FnMut(&Case) -> Result<(), String>,
) {
    let first = seed_from(std::env::var("ATOMOS_PROPTEST_SEED").ok(), name);
    for number in 0..cases_from(std::env::var("ATOMOS_PROPTEST_CASES").ok()) {
        let seed = first.wrapping_add(number);
        let case = draw(&mut SmallRng::seed_from_u64(seed));
        if let Err(why) = holds(&case) {
            panic!(
                "{name}: case {number} refused, seed {seed} (ATOMOS_PROPTEST_SEED={first}): \
                 {why}\n{case:#?}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_CASES, FNV_OFFSET_BASIS, cases_from, property, seed_from};

    /// Verifies: REQ-SHELL-334. Technique: partition. Oracle: the lead's
    /// ruling 3 of 2026-12-29 (`ATOMOS_PROPTEST_CASES`, 256 by default).
    #[test]
    fn the_case_count_is_the_variables_or_256() {
        assert_eq!(cases_from(None), DEFAULT_CASES);
        assert_eq!(cases_from(Some("many".to_owned())), DEFAULT_CASES);
        assert_eq!(cases_from(Some("7".to_owned())), 7);
    }

    /// Verifies: REQ-SHELL-334. Technique: partition. Oracle: the FNV-1a
    /// specification (the empty name hashes to the offset basis) and the
    /// lead's ruling 3 (a seed given is the seed used).
    #[test]
    fn the_seed_is_the_variables_or_the_names_hash() {
        assert_eq!(seed_from(None, ""), FNV_OFFSET_BASIS);
        assert_eq!(seed_from(Some("x".to_owned()), ""), FNV_OFFSET_BASIS);
        assert_eq!(seed_from(Some("42".to_owned()), "name"), 42);
        // FNV-1a of "a", as the specification's test vectors give it.
        assert_eq!(seed_from(None, "a"), 0xaf63_dc4c_8601_ec8c);
    }

    /// Verifies: REQ-SHELL-334. Technique: property. Oracle: an invariant
    /// (a property that holds draws every case and passes).
    #[test]
    fn a_property_that_holds_passes_over_every_case() {
        let mut drawn = 0_u64;
        property(
            "a_property_that_holds",
            |_| {
                drawn += 1;
                drawn
            },
            |_| Ok(()),
        );
        assert_eq!(
            drawn,
            cases_from(std::env::var("ATOMOS_PROPTEST_CASES").ok())
        );
    }

    /// Verifies: REQ-SHELL-334. Technique: partition. Oracle: the lead's
    /// ruling 3 (a refused case fails the test, naming its seed).
    #[test]
    #[should_panic(expected = "a_property_that_fails: case 0 refused, seed")]
    fn a_refused_case_fails_the_test_with_its_seed() {
        property(
            "a_property_that_fails",
            |_| 1,
            |_| Err("refused".to_owned()),
        );
    }
}
