// SPDX-License-Identifier: Apache-2.0

//! The matcher against the C library's answers, written down case by case
//! for one class of every branch of its reading (`common`), as characters
//! and as bytes.

mod common;

use atomos_fnmatch::{Flags, matches, matches_bytes};

/// Verifies: REQ-FORMAT-269. Technique: partition, boundary. Oracle:
/// reference (glibc 2.41's `fnmatch(3)`, each answer as it gave it, and as
/// the oracle test `glibc.rs` asks it again).
#[test]
fn every_class_of_a_pattern_matches_as_the_c_library_answers() {
    for &(pattern, name, flags, answer) in common::ANSWERED {
        assert_eq!(
            matches(pattern, name, flags),
            answer,
            "{pattern:?} against {name:?} with {flags:?}"
        );
        assert_eq!(
            matches_bytes(pattern.as_bytes(), name.as_bytes(), flags),
            answer,
            "{pattern:?} against {name:?} with {flags:?}, as bytes"
        );
    }
}

/// Verifies: REQ-FORMAT-269. Technique: boundary (a class's name at
/// glibc's `CHARCLASS_NAME_MAX`, 2048, and below it, as a set is read and
/// as the rest of a set that matched is passed over). Oracle: reference
/// (glibc 2.41's `fnmatch(3)`, each answer as it gave it, and as the
/// oracle test `glibc.rs` asks it again).
#[test]
fn a_class_s_name_is_read_up_to_the_c_library_s_limit() {
    for (pattern, answer) in common::at_the_class_limit() {
        assert_eq!(
            matches(&pattern, "a", Flags::NONE),
            answer,
            "{}",
            pattern.len()
        );
    }
}
