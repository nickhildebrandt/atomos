// SPDX-License-Identifier: Apache-2.0

//! The run of the CI driver a test is part of: the directory the driver
//! makes for each run (`target/ci/<run>/`) and names to every job it starts
//! in [`VARIABLE`], which a gate brings home whole as the run's evidence. A
//! window test keeps the pictures of a failed comparison there
//! (CONTRIBUTING §5d rule 32), and every image the acceptance tests build is
//! entered there, each held to one build of what it shares with the others
//! (decision 0318). Outside a run of the driver there is none.
//!
//! A test the driver's runner started is always part of its run: the
//! runner tells it the file it names its case in ([`crate::case::VARIABLE`])
//! and the run's directory together. One told the first and not the
//! second fails ([`directory`]) rather than keep its run's evidence nowhere
//! and hold its images to none of its run's -- a judge with nothing to
//! judge that passed.

use std::ffi::OsString;
use std::path::PathBuf;

/// The variable the CI driver names its run's directory in: the one name
/// `atomos-ci`'s task sets for every job, and every test reads.
pub const VARIABLE: &str = "ATOMOS_CI_RUN";

/// The directory of the run of the CI driver this process is part of; none
/// outside one.
///
/// # Panics
///
/// Where the driver's runner started this test and told it no run
/// ([`Untold`]).
#[must_use]
pub fn directory() -> Option<PathBuf> {
    directory_of(
        std::env::var_os(VARIABLE),
        std::env::var_os(crate::case::VARIABLE),
    )
    .unwrap_or_else(|untold| panic!("{}", atomos_error::said(&untold)))
}

atomos_error::error! {
    /// A test the driver's runner started, told the file it names its case in,
    /// and told no run's directory.
    #[error(
        "the CI driver's runner started this test (it names {case}) and named it no run in \
         {VARIABLE}: what the test keeps of its run would be kept nowhere, and its images \
         held to none of its run's (decision 0318)",
        case = crate::case::VARIABLE
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Untold;
}

/// [`directory`] as [`VARIABLE`] says it, `named`, in a process the
/// driver's runner started where `case` names the file it tells its case
/// in.
fn directory_of(
    named: Option<OsString>,
    case: Option<OsString>,
) -> Result<Option<PathBuf>, Untold> {
    match directory_named(named) {
        None if case.is_some_and(|case| !case.is_empty()) => Err(Untold),
        directory => Ok(directory),
    }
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

    use super::{Untold, VARIABLE, directory, directory_named, directory_of};

    /// What tells this test binary, started again for the test below, that
    /// it is the child that asks [`directory`] in its own environment.
    const ASKING: &str = "ATOMOS_TESTKIT_DRIVER_RUN_ASKING";

    /// The test the child is started for.
    const ASKED: &str =
        "driver_run::tests::a_test_the_runner_started_is_told_its_run_or_fails_saying_so";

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

    /// Verifies: REQ-BUILD-695. Technique: decision table of the run's
    /// directory (named, empty, unset) against the runner's case file
    /// (named, empty, unset). Oracle: specification: a test the driver's
    /// runner started is part of its run, and one told no run fails rather
    /// than judge its images against nothing.
    #[test]
    fn a_test_the_runner_started_and_told_no_run_fails() {
        let run = || Some("/srv/target/ci/1-2".into());
        let case = || Some("/srv/target/ci/1-2/results/a.case".into());
        let at = Some(Path::new("/srv/target/ci/1-2").to_path_buf());
        assert_eq!(directory_of(run(), case()), Ok(at.clone()));
        assert_eq!(directory_of(run(), None), Ok(at.clone()));
        assert_eq!(directory_of(run(), Some("".into())), Ok(at));
        assert_eq!(directory_of(None, case()), Err(Untold));
        assert_eq!(directory_of(Some("".into()), case()), Err(Untold));
        assert_eq!(directory_of(None, None), Ok(None), "a test run by hand");
        assert_eq!(directory_of(None, Some("".into())), Ok(None));
        assert!(Untold.to_string().contains("ATOMOS_CI_RUN"));
    }

    /// Verifies: REQ-BUILD-695. Technique: equivalence classes of a
    /// process the runner started (told its run, told none), each a
    /// process of its own whose environment is set as the runner sets it.
    /// Oracle: specification: a test told its run answers its directory,
    /// and one told none fails, saying why whole.
    #[test]
    fn a_test_the_runner_started_is_told_its_run_or_fails_saying_so() {
        if std::env::var_os(ASKING).is_some() {
            println!("asked: {:?}", directory());
            return;
        }
        let asked = |run: Option<&str>| {
            let mut child = crate::run::command(std::env::current_exe().expect("this test binary"));
            child
                .args(["--exact", ASKED, "--test-threads=1", "--nocapture"])
                .env(ASKING, "1")
                .env(crate::case::VARIABLE, "/srv/target/ci/1-2/a.case");
            match run {
                Some(run) => child.env(VARIABLE, run),
                None => child.env_remove(VARIABLE),
            };
            let output = child.output().expect("the child ran");
            let said = [output.stdout, output.stderr].concat();
            (
                output.status.success(),
                String::from_utf8_lossy(&said).into_owned(),
            )
        };
        let (told, said) = asked(Some("/srv/target/ci/1-2"));
        assert!(told, "{said}");
        assert!(
            said.contains("asked: Some(\"/srv/target/ci/1-2\")"),
            "{said}"
        );
        let (told, said) = asked(None);
        assert!(!told, "{said}");
        assert!(said.contains(&Untold.to_string()), "{said}");
        assert!(!said.contains("asked: "), "{said}");
    }
}
