// SPDX-License-Identifier: Apache-2.0

//! The case a test ran, told to the run that times it.
//!
//! A test that picks one of its cases as it runs -- by the day, as the
//! pairwise variants' does -- takes a different time with each, and a time
//! is judged against the level of the runs before it of the same thing
//! (`atomos_ci::judge`). The run that starts an acceptance test cannot know
//! the case beforehand, so the test tells it ([`ran`]): the run names a file
//! in [`VARIABLE`], the test writes its case's name there, and the run keeps
//! the test's time under the test's name and its case's, `<test>[<case>]`,
//! as parameterised tests are commonly named (pytest's node IDs). A time is
//! then held to its own case's runs alone, and a case with none before it is
//! recorded, not judged, as a new test is. A test run by itself, outside
//! such a run, is named no file and tells nothing.

use std::ffi::OsString;
use std::path::PathBuf;

/// What names the file a test writes its case's name to, where its run asks.
pub const VARIABLE: &str = "ATOMOS_ACCEPTANCE_CASE";

/// The name of a test's case: one word of ASCII letters, digits, `-`, `_`
/// and `.`, which sits in a history's tab-separated name between brackets
/// and in a line the judge splits at white space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case(String);

/// A name that is no word a case can be named by.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{name:?} names no case: a case's name is one word of ASCII letters, digits, '-', '_' and '.'"
)]
pub struct Unnamed {
    /// The name.
    pub name: String,
}

impl Case {
    /// The case `name` names.
    ///
    /// # Errors
    ///
    /// Where `name` is empty, or holds anything but ASCII letters, digits,
    /// `-`, `_` and `.`.
    pub fn named(name: &str) -> Result<Self, Unnamed> {
        let word = !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        if word {
            Ok(Self(name.to_owned()))
        } else {
            Err(Unnamed {
                name: name.to_owned(),
            })
        }
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// Tells the run that times this test that it ran `case`, where the run
/// names a file in [`VARIABLE`]; and the test's record, in or outside a run,
/// which is kept under the test's name and the case's
/// ([`crate::evidence`]).
///
/// # Panics
///
/// Where the file the run names cannot be written: a time kept under the
/// test's name alone would be judged against its other cases'.
pub fn ran(case: &Case) {
    crate::evidence::cased(case.name());
    let _ = told_at(std::env::var_os(VARIABLE), case);
}

/// [`ran`], the file as `named` names it: none where it is unset or empty.
/// The file the case was told in, where there was one.
fn told_at(named: Option<OsString>, case: &Case) -> Option<PathBuf> {
    let file = named.filter(|file| !file.is_empty()).map(PathBuf::from)?;
    std::fs::write(&file, case.name()).unwrap_or_else(|error| {
        panic!(
            "the case {} could not be told in {}: {}",
            case.name(),
            file.display(),
            atomos_error::said(&error)
        )
    });
    Some(file)
}

#[cfg(test)]
mod tests {
    use super::{Case, Unnamed, VARIABLE, ran, told_at};

    /// Verifies: REQ-CI-777. Technique: partition. Oracle: specification.
    #[test]
    fn a_case_is_named_by_one_word() {
        for name in ["v0", "a-sealed-router", "apart", "x_1.2"] {
            assert_eq!(
                Case::named(name).map(|case| case.name().to_owned()),
                Ok(name.to_owned())
            );
        }
        for name in ["", "two words", "tab\there", "line\n", "[v0]", "\u{e4}"] {
            assert_eq!(
                Case::named(name),
                Err(Unnamed {
                    name: name.to_owned()
                })
            );
        }
        assert_eq!(
            Unnamed {
                name: "a b".to_owned()
            }
            .to_string(),
            "\"a b\" names no case: a case's name is one word of ASCII letters, digits, '-', '_' \
             and '.'"
        );
    }

    /// Verifies: REQ-CI-777. Technique: partition. Oracle: specification.
    #[test]
    fn the_case_is_told_in_the_file_the_run_names_and_without_one_in_none() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("test.case");
        let case = Case::named("v3").expect("a word");
        assert_eq!(told_at(None, &case), None);
        assert_eq!(told_at(Some("".into()), &case), None);
        assert_eq!(
            told_at(Some(file.clone().into_os_string()), &case),
            Some(file.clone())
        );
        assert_eq!(std::fs::read_to_string(&file).expect("told"), "v3");
    }

    /// Verifies: REQ-CI-777. Technique: partition. Oracle: specification.
    #[test]
    fn a_test_run_by_itself_tells_its_case_to_nobody() {
        assert_eq!(std::env::var_os(VARIABLE), None, "no run times this test");
        ran(&Case::named("v3").expect("a word"));
    }

    /// Verifies: REQ-CI-777. Technique: fault-injection. Oracle: specification.
    #[test]
    #[should_panic(expected = "the case v3 could not be told in /nonexistent-atomos/test.case")]
    fn a_case_that_cannot_be_told_fails_the_test() {
        let _ = told_at(
            Some("/nonexistent-atomos/test.case".into()),
            &Case::named("v3").expect("a word"),
        );
    }
}
