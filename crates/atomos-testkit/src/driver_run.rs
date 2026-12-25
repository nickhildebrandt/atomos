// SPDX-License-Identifier: Apache-2.0

//! The run of the CI driver a test is part of: the directory the driver
//! makes for each run (`target/ci/<run>/`) and names to every job it starts
//! in [`VARIABLE`], which a gate brings home whole as the run's evidence. A
//! window test keeps the pictures of a failed comparison there
//! (CONTRIBUTING §5d rule 32), and every image the acceptance tests build is
//! entered there, each held to one build of what it shares with the others
//! (decision 0318). Outside a run of the driver there is none.

use std::ffi::OsString;
use std::path::PathBuf;

/// The variable the CI driver names its run's directory in: the one name
/// `atomos-ci`'s task sets for every job, and every test reads.
pub const VARIABLE: &str = "ATOMOS_CI_RUN";

/// The directory of the run of the CI driver this process is part of; none
/// outside one.
#[must_use]
pub fn directory() -> Option<PathBuf> {
    directory_named(std::env::var_os(VARIABLE))
}

/// [`directory`] as [`VARIABLE`] says it, `named`: a directory, where it
/// names one, and none where it is unset or empty.
fn directory_named(named: Option<OsString>) -> Option<PathBuf> {
    named
        .filter(|directory| !directory.is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::directory_named;

    /// Verifies: REQ-BUILD-695. Technique: partition. Oracle: specification.
    #[test]
    fn a_run_of_the_driver_is_the_directory_the_variable_names_and_only_there() {
        assert_eq!(
            directory_named(Some("/srv/target/ci/1-2".into())),
            Some(Path::new("/srv/target/ci/1-2").to_path_buf())
        );
        assert_eq!(directory_named(Some("".into())), None);
        assert_eq!(directory_named(None), None);
    }
}
