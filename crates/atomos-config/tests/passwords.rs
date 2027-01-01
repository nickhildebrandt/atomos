// SPDX-License-Identifier: Apache-2.0

//! The password policy as a project writes it (decision 0270): its one
//! field read and refused at the project file's line where it is out of
//! range or the standard itself -- and, until the login daemon holds it,
//! every written policy refused at its line as not built (roadmap M6.29),
//! after what it writes wrong on its own terms.

mod common;

use atomos_config::error::Error;

use common::projects::of_a_project;
use common::refusals::each_of;

/// Verifies: REQ-CONFIG-732. Technique: boundary values of the minimum --
/// below the range, above it, the standard. Oracle: decision 0270 (8 to 64, the standard written turned
/// away), and the refusal of a part not built said after it.
#[test]
fn a_minimum_out_of_range_or_the_standard_itself_is_refused_at_the_project_s_line() {
    for (written, says) in [
        ("7", "8 to 64"),
        ("65", "8 to 64"),
        ("15", "the standard written"),
    ] {
        let error =
            of_a_project(&format!("passwords:\n  minimum_length: {written}\n")).expect_err(written);
        let [Error::Invalid(refused), Error::Unbuilt(unbuilt)] = each_of(&error).as_slice() else {
            panic!("{written}: {}", atomos_error::said(&error));
        };
        assert_eq!(refused.field, "passwords.minimum_length");
        assert_eq!(refused.location.line, 2);
        assert!(
            refused.expected.contains(says) || refused.problem.contains(says),
            "{written}: {refused:?}"
        );
        assert_eq!(
            (unbuilt.field.as_str(), unbuilt.row),
            ("passwords", "M6.29")
        );
    }
}

/// Verifies: REQ-CONFIG-732. Technique: partition of a policy the reader
/// takes -- stricter than the standard, below it (a weakening the project
/// would acknowledge), none. Oracle: D-20261226-1701: nothing on a machine
/// holds the policy yet, so a written one is refused at its line as not
/// built, never taken with a warning; no block is the standard's, taken.
#[test]
fn a_policy_the_reader_takes_is_refused_as_not_built_until_the_login_holds_it() {
    for minimum in ["20", "8"] {
        let error =
            of_a_project(&format!("passwords:\n  minimum_length: {minimum}\n")).expect_err(minimum);
        let Error::Unbuilt(refused) = &error else {
            panic!("{minimum}: {}", atomos_error::said(&error));
        };
        assert_eq!(
            (
                refused.field.as_str(),
                refused.location.line,
                refused.location.column,
                refused.row
            ),
            ("passwords", 1, 1, "M6.29"),
            "{minimum}"
        );
        assert!(refused.part.contains("login daemon"), "{refused:?}");
    }
    // No block: no policy written, the standard's, and nothing refused.
    let config = of_a_project("").expect("taken");
    assert!(config.passwords.is_none());
}
