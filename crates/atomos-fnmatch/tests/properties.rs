// SPDX-License-Identifier: Apache-2.0

//! The matcher against the standard's definition written apart, by
//! recursion; its two forms against each other; and the literal pattern
//! of a text against the text.

use atomos_fnmatch::{Flags, literal, matches, matches_bytes};
use proptest::prelude::{prop, prop_assert, prop_assert_eq, proptest};

/// Whether `name` matches `pattern` by POSIX.1-2024's definition (XCU
/// 2.14.1, 2.14.3), read as directly as it is written and tried every way:
/// `*` any run, `?` any one, `\` the next character as itself unless
/// `noescape`, and under `pathname` no wildcard taking a `/`. Patterns of
/// these alone, without sets.
fn defined(pattern: &[u8], name: &[u8], noescape: bool, pathname: bool) -> bool {
    let wild = |byte: u8| !(pathname && byte == b'/');
    match pattern.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => {
            defined(rest, name, noescape, pathname)
                || name.split_first().is_some_and(|(&first, after)| {
                    wild(first) && defined(pattern, after, noescape, pathname)
                })
        }
        Some((b'?', rest)) => name
            .split_first()
            .is_some_and(|(&first, after)| wild(first) && defined(rest, after, noescape, pathname)),
        Some((b'\\', rest)) if !noescape => match (rest.split_first(), name.split_first()) {
            (Some((escaped, rest)), Some((first, after))) => {
                escaped == first && defined(rest, after, noescape, pathname)
            }
            // A trailing `\` matches nothing.
            _ => false,
        },
        Some((byte, rest)) => name.split_first().is_some_and(|(first, after)| {
            byte == first && defined(rest, after, noescape, pathname)
        }),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-FORMAT-269. Technique: property over patterns of
    /// wildcards, escapes, `/` and `.`, and names of the same. Oracle:
    /// reference (the standard's definition, by recursion, written apart).
    #[test]
    fn a_pattern_of_wildcards_matches_as_the_standard_defines(
        pattern in "[ab/.*?\\\\]{0,8}",
        name in "[ab/.\\\\*]{0,8}",
        noescape in prop::bool::ANY,
    ) {
        let flags = if noescape { Flags::NOESCAPE } else { Flags::NONE };
        prop_assert_eq!(
            matches(&pattern, &name, flags),
            defined(pattern.as_bytes(), name.as_bytes(), noescape, false)
        );
    }

    /// Verifies: REQ-FORMAT-269. Technique: property over patterns of
    /// wildcards and `/`, and paths. Oracle: reference (the standard's
    /// definition of `FNM_PATHNAME`, by recursion, written apart).
    #[test]
    fn under_pathname_no_wildcard_matches_a_slash(
        pattern in "[ab/*?]{0,8}",
        name in "[ab/]{0,8}",
    ) {
        prop_assert_eq!(
            matches(&pattern, &name, Flags::PATHNAME),
            defined(pattern.as_bytes(), name.as_bytes(), false, true)
        );
    }

    /// Verifies: REQ-FORMAT-269. Technique: property over every
    /// character the reading knows and every flag. Oracle: relation (an
    /// ASCII text read as characters and as bytes is the same text).
    #[test]
    fn characters_and_bytes_match_alike_where_they_are_one(
        pattern in "[ab./*?\\\\\\[\\]!^:=-]{0,12}",
        name in "[ab./\\\\\\[\\]!:=-]{0,8}",
        flags in 0_u8..8,
    ) {
        let flags = [Flags::PATHNAME, Flags::NOESCAPE, Flags::PERIOD]
            .into_iter()
            .enumerate()
            .filter(|(bit, _)| (flags >> bit) & 1 == 1)
            .fold(Flags::NONE, |all, (_, flag)| all | flag);
        prop_assert_eq!(
            matches(&pattern, &name, flags),
            matches_bytes(pattern.as_bytes(), name.as_bytes(), flags)
        );
    }

    /// Verifies: REQ-FORMAT-269. Technique: property over texts of every
    /// character a pattern reads as its own, and others. Oracle: relation
    /// (a text's literal pattern matches the text alone).
    #[test]
    fn a_text_s_literal_pattern_matches_that_text_alone(
        text in "[a*?\\[\\]\\\\!\u{e9}]{0,6}",
        other in "[a*?\\[\\]\\\\!\u{e9}]{0,6}",
    ) {
        prop_assert!(matches(&literal(&text), &text, Flags::NONE));
        prop_assert_eq!(matches(&literal(&text), &other, Flags::NONE), text == other);
    }
}
