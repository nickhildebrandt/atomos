// SPDX-License-Identifier: Apache-2.0

//! The timelines of the commands the acceptance tests run (roadmap M15.49's
//! `ATOMOS_TIMINGS`, docs/cli.md "Its timeline"): the effect stage names a
//! directory of its run's in [`VARIABLE`], and each `atomos` a test starts
//! writes its timeline into a file of its own there ([`file()`]) -- every
//! step of every image built, and every phase of every machine tested,
//! with its time -- which the driver sums by phase once the stage ends
//! (`atomos_ci::timelines`). A run that names none times nothing.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// What names the directory the commands' timelines are written to: the
/// effect stage's, which the CI's driver makes and names
/// (`atomos_ci::timelines::VARIABLE`, the same word).
pub const VARIABLE: &str = "ATOMOS_CI_TIMELINES";

/// How many commands this process has timed: each one's file numbered in
/// the order they started.
static STARTED: AtomicUsize = AtomicUsize::new(0);

/// The file the next command a test starts writes its timeline to, for
/// `ATOMOS_TIMINGS`, where [`VARIABLE`] names a directory (`file_in`).
#[must_use]
pub fn file() -> Option<PathBuf> {
    file_in(std::env::var_os(VARIABLE))
}

/// [`file()`] in the directory `named`, where it names one and is not empty
/// -- made where it is not there yet, as a run of the effect stage's tests
/// outside the driver finds it: one that cannot be made is the command's to
/// say, which stops before it starts. Named after the test -- the name of
/// the thread it runs on, as the test harness names it -- and numbered by
/// the process and the order it started its commands in, so that two
/// processes of one test, or the threads without a name of two, never
/// write one file. None where it names none.
fn file_in(named: Option<OsString>) -> Option<PathBuf> {
    let directory = PathBuf::from(named.filter(|directory| !directory.is_empty())?);
    let test = std::thread::current().name().map(str::to_owned);
    // Its failure is said by the command, which cannot make its file there.
    let _made = std::fs::create_dir_all(&directory);
    // Ordering: Relaxed -- the counter numbers the commands alone, each
    // number taken once; it publishes no data another thread reads.
    Some(numbered(
        &directory,
        test.as_deref(),
        (std::process::id(), STARTED.fetch_add(1, Ordering::Relaxed)),
    ))
}

/// The file of the `number`th command `test` started in the process
/// `process`, in `directory`: the test's name, the process and the number,
/// and `.json`; a thread without a name -- no test's -- is `unnamed`.
fn numbered(directory: &Path, test: Option<&str>, (process, number): (u32, usize)) -> PathBuf {
    directory.join(format!(
        "{}.{process}-{number:03}.json",
        test.unwrap_or("unnamed")
    ))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::{file_in, numbered};

    /// Technique: equivalence partition -- a test's thread, a thread
    /// without a name. Oracle: the file the driver's summary reads a test's
    /// name back from, `<test>.<number>.json`.
    #[test]
    fn a_command_s_timeline_is_named_after_its_test_and_its_place_in_order() {
        let directory = Path::new("/run/timelines");
        assert_eq!(
            numbered(directory, Some("pools::a_pool_keeps_its_leases"), (41, 7)),
            directory.join("pools::a_pool_keeps_its_leases.41-007.json")
        );
        assert_eq!(
            numbered(directory, None, (41, 0)),
            directory.join("unnamed.41-000.json")
        );
    }

    /// Technique: equivalence partition of the variable -- unset, empty,
    /// a directory. Oracle: a run that names no directory times nothing,
    /// and one that does numbers each command after the one before.
    #[test]
    fn only_a_directory_named_gets_timelines_each_after_the_last() {
        assert_eq!(file_in(None), None);
        assert_eq!(file_in(Some(OsString::new())), None);
        let test = "timelines::tests::only_a_directory_named_gets_timelines_each_after_the_last";
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let directory = at.path().join("made");
        let first = file_in(Some(directory.clone().into_os_string())).expect("a file");
        let second = file_in(Some(directory.clone().into_os_string())).expect("a file");
        assert!(directory.is_dir(), "{} made", directory.display());
        let process = std::process::id();
        let number = |file: &Path| {
            let name = file
                .file_name()
                .and_then(|name| name.to_str())
                .expect("a name");
            name.strip_prefix(&format!("{test}.{process}-"))
                .and_then(|rest| rest.strip_suffix(".json"))
                .and_then(|number| number.parse::<usize>().ok())
                .unwrap_or_else(|| panic!("{name}"))
        };
        assert_eq!(first.parent(), Some(directory.as_path()));
        assert!(number(&second) > number(&first));
    }
}
