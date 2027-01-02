// SPDX-License-Identifier: Apache-2.0

//! The run of QEMU acceptance tests whose image steps a test shares with
//! the others of the run, or compares with them (D-20261229-1656, amending
//! Q-081), and the index tables and compressed blocks with them
//! (D-20261230-1927-17): a directory the runner that starts `cargo test`
//! makes, names in one variable and takes away as the run ends -- the CI
//! driver's effect stage, a lane's `vm-qemu.sh` -- [`SHARED`] where the
//! run's tests share the results of steps with the same key, and the
//! tables and blocks with the same name, each distinct one made once, and
//! [`COMPARED`] for the nightly run that shares nothing and holds every
//! one to the first kept under its key. No variable, no run: a person's
//! plain `cargo test` keeps every step, table and block in the test's own
//! cache, as before.
//!
//! What a test does with it is the acceptance harness's: the tests meant
//! to share link the run's directory into their caches, and the engine
//! keeps and serves there (`atomos_engine::store::STEPS_SHARED`).

use std::ffi::OsString;
use std::path::PathBuf;

/// The variable naming the directory of a run whose tests share their
/// steps' results.
pub const SHARED: &str = "ATOMOS_TEST_STEPS_SHARED";

/// The variable naming the directory of a run whose tests share nothing
/// and compare their steps' results.
pub const COMPARED: &str = "ATOMOS_TEST_STEPS_COMPARED";

/// What the run does with its tests' steps, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Steps {
    /// Shared, in the directory.
    Shared(PathBuf),
    /// Compared, in the directory.
    Compared(PathBuf),
}

/// The run this process is part of, as its runner named it; none where it
/// named none.
///
/// # Errors
///
/// [`Both`] where both variables name a directory: a run shares or
/// compares, and a test that guessed which would judge the other.
pub fn of_this_run() -> Result<Option<Steps>, Both> {
    named(std::env::var_os(SHARED), std::env::var_os(COMPARED))
}

atomos_error::error! {
    /// A run named to share and to compare at once.
    #[error(
        "the run names a directory its tests share their steps in ({SHARED}) and one they compare \
         them in ({COMPARED}): a run does one (D-20261229-1656)"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Both;
}

/// [`of_this_run`] as the variables say it, `shared` and `compared`: an
/// empty one names nothing.
///
/// # Errors
///
/// [`Both`] where both name a directory.
fn named(shared: Option<OsString>, compared: Option<OsString>) -> Result<Option<Steps>, Both> {
    let directory = |named: Option<OsString>| {
        named
            .filter(|directory| !directory.is_empty())
            .map(PathBuf::from)
    };
    match (directory(shared), directory(compared)) {
        (Some(_), Some(_)) => Err(Both),
        (Some(shared), None) => Ok(Some(Steps::Shared(shared))),
        (None, Some(compared)) => Ok(Some(Steps::Compared(compared))),
        (None, None) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Both, Steps, named};

    /// Verifies: REQ-TEST-225. Technique: decision table of the two
    /// variables (a directory, empty, unset). Oracle: D-20261229-1656: the
    /// variable is the one switch, and a run shares or compares.
    #[test]
    fn a_run_shares_or_compares_where_its_variable_names_a_directory_and_otherwise_nothing() {
        let at = || Some("/srv/work/runs/a/steps".into());
        let place = Path::new("/srv/work/runs/a/steps").to_path_buf();
        assert_eq!(named(at(), None), Ok(Some(Steps::Shared(place.clone()))));
        assert_eq!(named(None, at()), Ok(Some(Steps::Compared(place.clone()))));
        assert_eq!(named(at(), Some("".into())), Ok(Some(Steps::Shared(place))));
        assert_eq!(named(None, None), Ok(None), "a person's cargo test");
        assert_eq!(named(Some("".into()), Some("".into())), Ok(None));
        assert_eq!(named(at(), at()), Err(Both));
        assert!(Both.to_string().contains("ATOMOS_TEST_STEPS_SHARED"));
        assert_eq!(super::of_this_run(), Ok(None), "this test's run names none");
    }
}
