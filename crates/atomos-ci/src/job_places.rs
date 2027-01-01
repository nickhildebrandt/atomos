// SPDX-License-Identifier: Apache-2.0

//! The places of its own a test job of the run runs its tests in
//! (`places`): a temporary directory and a home below the run's
//! temporary directory, told the job's program (`placed`), and a
//! directory in `SHARED_MEMORY` for its tests' sockets, each removed as
//! the job ends; and what the run says of them once
//! (`temporary_said`). Split from [`crate::run`], which holds each job
//! to its end and hands it these.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use crate::plan::Tests;
use crate::process::Program;

/// The places of its own a job of `need` runs its tests in, where it runs
/// tests: a directory below the run's temporary directory, holding its
/// temporary directory and its home ([`placed`]), so that two test jobs
/// side by side -- which run the same tests at once, the affected tests
/// and coverage -- never meet in a path a test chose: a socket, a lock, a
/// file of the user's configuration (stage2order, 2026-12-25). Removed as
/// the job ends; none for a job that runs no tests.
///
/// Named as short as they can be -- the job's temporary directory ten
/// bytes below the run's, `/cXXXXXX/t` --, which no socket's room depends
/// on any more: a test reaches its sockets through the test kit's link in
/// `/tmp` wherever its directory lies (`atomos_testkit::shallow`, §5d rule
/// 31; socketroom, after archreview-r128 R128-2 found the release host's
/// `/srv/work/release/tmp` and `ci-XXXXXX/tmp` below it too deep for a
/// test's nested directory). What the length still decides is how long a
/// path is that a test or a program it starts says whole -- a message, a
/// file's name in a record --, and a job's places add no more to it than
/// they must.
///
/// # Errors
///
/// What the file system answered where a place could not be made.
pub(crate) fn places(need: &crate::plan::Need) -> Result<Option<Places>, std::io::Error> {
    if need.tests == Tests::None {
        return Ok(None);
    }
    let made = tempfile::Builder::new().prefix(PREFIX).tempdir()?;
    for place in [TEMPORARY, HOME] {
        std::fs::create_dir(made.path().join(place))?;
    }
    let shallow = tempfile::Builder::new()
        .prefix("atomos-job-")
        // Its owner's to list, any user's to pass: a test whose parties run
        // as other users starts them below it; each test's own directory
        // in it is its owner's alone (`atomos_testkit::shallow::directory`).
        .permissions(std::fs::Permissions::from_mode(0o711))
        .tempdir_in(SHARED_MEMORY)?;
    Ok(Some(Places { made, shallow }))
}

/// A test job's places of its own ([`places`]), removed with this: its
/// temporary directory and its home, and the directory its tests make
/// their shallow ones in, for a socket reached by its path -- in
/// [`SHARED_MEMORY`], rule 31's place (CONTRIBUTING §5d rule 31,
/// archreview-r104 R104-4), handed as [`crate::inputs::SHALLOW`].
#[derive(Debug)]
pub(crate) struct Places {
    /// The directory of its temporary directory and its home.
    pub(crate) made: tempfile::TempDir,
    /// The directory its tests make their shallow ones in.
    pub(crate) shallow: tempfile::TempDir,
}

impl Places {
    /// The directory of its temporary directory and its home.
    pub(crate) fn path(&self) -> &Path {
        self.made.path()
    }
}

/// Where each test job's shallow directory is made: the machine's file
/// system in memory (`atomos_testkit::shallow::SHARED_MEMORY`).
pub(crate) const SHARED_MEMORY: &str = "/dev/shm";

/// What a run whose temporary directory is `below` says once of its test
/// jobs' places: where their temporary directories and homes lie, and on
/// which file system; and where their tests' sockets lie.
pub(crate) fn temporary_said(below: &Path) -> String {
    format!(
        "each test job's temporary files and home: a directory of its own in {}, {}, removed at \
         its end; its tests' sockets: a directory of its own in {SHARED_MEMORY}, likewise",
        below.display(),
        crate::process::lying(below)
    )
}

/// The start of the name of a job's places, six random characters after
/// it, as `tempfile` draws them.
const PREFIX: &str = "c";

/// A job's temporary directory, below its places.
const TEMPORARY: &str = "t";

/// A job's home, below its places.
const HOME: &str = "h";

/// `program` told the places below `places` for its own: `TMPDIR`, `HOME`
/// and the XDG base directories in that home; the toolchain where the run
/// keeps it -- `CARGO_HOME` and `RUSTUP_HOME` as `variable` says them, or
/// in the run's home, where cargo and rustup would look without them --
/// so that a home of its own moves no toolchain and no crate registry.
pub(crate) fn placed(
    program: Program,
    places: &Path,
    variable: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Program {
    let home = places.join(HOME);
    let run_s = variable("HOME").map(PathBuf::from);
    let program = [("CARGO_HOME", ".cargo"), ("RUSTUP_HOME", ".rustup")]
        .into_iter()
        .fold(program, |program, (name, below)| {
            match variable(name)
                .map(PathBuf::from)
                .or_else(|| run_s.as_ref().map(|home| home.join(below)))
            {
                Some(kept) => program.env(name, kept),
                None => program,
            }
        });
    [
        ("XDG_CONFIG_HOME", ".config"),
        ("XDG_CACHE_HOME", ".cache"),
        ("XDG_DATA_HOME", ".local/share"),
        ("XDG_STATE_HOME", ".local/state"),
    ]
    .into_iter()
    .fold(
        program
            .env("TMPDIR", places.join(TEMPORARY))
            .env("HOME", &home),
        |program, (name, below)| program.env(name, home.join(below)),
    )
}

#[cfg(test)]
mod tests {
    use super::{SHARED_MEMORY, temporary_said};

    /// Verifies: REQ-CI-773; archreview-r104 R104-4. Technique: one case of a run's
    /// temporary directory. Oracle: the note's words, and the file system
    /// the run's note names (`process::temporary`'s form); the names the
    /// tests read, as the testkit's shallow directory has them.
    #[test]
    fn a_run_says_once_where_its_test_jobs_places_lie() {
        let run = tempfile::tempdir().expect("a directory of the test's own");
        let said = temporary_said(run.path());
        assert!(
            said.starts_with(&format!(
                "each test job's temporary files and home: a directory of its own in {}, on ",
                run.path().display()
            )),
            "{said}"
        );
        assert!(
            said.ends_with(
                ", removed at its end; its tests' sockets: a directory of its own in /dev/shm, \
                 likewise"
            ),
            "{said}"
        );
        assert_eq!(crate::inputs::SHALLOW, atomos_testkit::shallow::VARIABLE);
        assert_eq!(SHARED_MEMORY, atomos_testkit::shallow::SHARED_MEMORY);
    }
}
