// SPDX-License-Identifier: Apache-2.0

//! What a test's own binary says when it is run again for one of its tests,
//! as the test's child: a test whose oracle is what a program writes on its
//! standard streams -- past libtest's capture, as a CI job's log holds a
//! test program's streams -- or how it ends once its reader has gone, runs
//! the work in that child and reads it here. The child, finding the
//! variable it is given set, does its part and ends. A child the test only
//! starts and waits for is [`crate::run::test_started`]'s.

use std::ffi::OsStr;
use std::process::{Child, ExitStatus, Output, Stdio};

use atomos_syscall::process::PidfdFlags;
use atomos_syscall_process::process::Pid;

use crate::run::{Error, Run, command, ended, watched};
use crate::timeout::Timeout;

/// This test binary run for the test `test` alone, with `variable` set to
/// `value`, to its end within `within`: what it said on its standard output
/// and error, apart, and its status -- [`crate::run::test_started`]'s twin for a test
/// whose oracle is what its child says, as a CI job's log holds a test
/// program's streams. The child runs as a job runs it, its output not
/// shown through (`--nocapture` is not given), so that what it writes past
/// libtest's capture is what the test reads.
///
/// # Errors
///
/// Where the binary cannot be named, or [`Run::output`]'s.
pub fn test_output(
    test: &str,
    variable: &str,
    value: impl AsRef<OsStr>,
    within: Timeout,
) -> Result<Output, Error> {
    Run::new(started_for(test, std::env::current_exe())?)
        .args(["--exact", test, "--test-threads=1"])
        .env(variable, value)
        .timeout(within)
        .output()
}

/// This test binary run for the test `test` alone, with `variable` set to
/// `value`, its standard output read until it says the line `heard` and
/// then read no more -- its reader gone, as `head` goes once it has its
/// lines -- and the status it ended with within `within` of its own time:
/// [`test_output`]'s twin for a test whose oracle is how a program ends
/// that goes on answering a reader that went away. Its standard error is
/// discarded. The read is bounded by `within` too ([`watched`]): a child
/// that never says `heard` is killed then, which ends the read, and so is
/// one that does not end ([`ended`]). It is reaped however the run went.
///
/// # Errors
///
/// [`Error::NotStarted`] where the binary cannot be named or started;
/// [`Error::NotFollowed`] where it never said `heard` -- the status it
/// ended with said -- or what it said or its end could not be read.
pub fn test_unread(
    test: &str,
    variable: &str,
    value: impl AsRef<OsStr>,
    heard: &str,
    within: Timeout,
) -> Result<ExitStatus, Error> {
    let not_followed = |source| Error::NotFollowed {
        ran: test.to_owned(),
        source,
    };
    let spawned = command(started_for(test, std::env::current_exe())?)
        .args(["--exact", test, "--test-threads=1"])
        .env(variable, value)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = started_for(test, spawned)?;
    let came =
        read_until(&mut child, heard, within).and_then(|came| ended(&child, within).map(|_| came));
    // Ended before it is reaped, however the run went: a child the run could
    // not follow is ended here, and one that has ended already -- unreaped
    // until the wait below, so its number is still its own -- is not
    // touched. The kill's own answer is not judged: the wait reaps the
    // child either way, and says it where it cannot.
    let _unjudged = child.kill();
    let status = child.wait().map_err(not_followed)?;
    came.map_err(not_followed)?
        .then_some(status)
        .ok_or_else(|| {
            not_followed(std::io::Error::other(format!(
                "it never said {heard:?}, and ended {status}"
            )))
        })
}

/// Whether `child` said the line `heard` on its standard output, read
/// within `within` of its own time ([`watched`]): its output dropped once
/// the line came, or at its end.
fn read_until(child: &mut Child, heard: &str, within: Timeout) -> Result<bool, std::io::Error> {
    let said = child.stdout.take();
    let pid = Pid::from_child(child.id()).ok_or_else(|| std::io::Error::other("no process"))?;
    let process = atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty())?;
    watched(std::os::fd::AsFd::as_fd(&process), within, || {
        said.map(std::io::BufReader::new)
            .into_iter()
            .flat_map(std::io::BufRead::lines)
            .map_while(Result::ok)
            .any(|line| line == heard)
    })
}

/// What a step of starting the test `test` came to -- the test binary as
/// the system named it, the child as it was started -- as it is, or
/// [`Error::NotStarted`] of the test, and why, where the step failed.
fn started_for<T>(test: &str, step: Result<T, std::io::Error>) -> Result<T, Error> {
    step.map_err(|source| Error::NotStarted {
        ran: test.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, started_for, test_output, test_unread};
    use crate::timeout::Timeout;

    /// The variable that makes this test binary's child do its part.
    const CHILD: &str = "ATOMOS_TESTKIT_CHILD_OUTPUT_CHILD";

    /// Run by itself as its own child, the test writes past libtest's
    /// capture on both streams; as itself, it reads both back, apart, with
    /// its child's status -- one test, which asserts every time it runs
    /// alone.
    #[test]
    #[expect(clippy::disallowed_methods, reason = "the test's streams: no state")]
    fn a_test_s_output_is_what_it_wrote_on_each_stream_and_its_status() {
        const NAME: &str =
            "child_output::tests::a_test_s_output_is_what_it_wrote_on_each_stream_and_its_status";
        if std::env::var_os(CHILD).is_some() {
            // Each stream opened anew by its name, as a program the test
            // runs writes to it: past libtest's capture.
            let write = |stream: &str, text: &[u8]| {
                let mut opened = std::fs::OpenOptions::new()
                    .append(true)
                    .open(stream)
                    .expect("opened");
                std::io::Write::write_all(&mut opened, text).expect("written");
            };
            write("/dev/stdout", b"onto the output\n");
            write("/dev/stderr", b"onto the error\n");
            return;
        }
        let said = test_output(NAME, CHILD, "1", Timeout::Start).expect("the child ran");
        let printed = String::from_utf8_lossy(&said.stdout);
        let logged = String::from_utf8_lossy(&said.stderr);
        assert!(said.status.success(), "{printed}{logged}");
        // Written past the capture, the child's line lands inside libtest's
        // own, as in a CI job's log: read the summary, not the test's line.
        assert!(printed.contains("onto the output\n"), "{printed}");
        assert!(printed.contains("test result: ok. 1 passed"), "{printed}");
        assert!(!printed.contains("onto the error"), "{printed}");
        assert!(logged.contains("onto the error\n"), "{logged}");
    }

    /// Run by itself as its own child, the test writes a line past libtest's
    /// capture until a write fails, and ends with a status of its own then;
    /// as itself, it stops reading at that line and holds that its child
    /// met the reader gone -- one test, which asserts every time it runs
    /// alone. Technique: scenario. Oracle: pipe(7), a write to a pipe whose
    /// reading end is closed fails (`EPIPE`; Rust's runtime ignores
    /// `SIGPIPE`).
    #[test]
    #[expect(clippy::disallowed_methods, reason = "the test's streams: no state")]
    fn a_test_read_until_its_line_meets_the_reader_gone() {
        const NAME: &str = "child_output::tests::a_test_read_until_its_line_meets_the_reader_gone";
        if std::env::var_os(CHILD).is_some() {
            let mut opened = std::fs::OpenOptions::new()
                .append(true)
                .open("/dev/stdout")
                .expect("opened");
            while std::io::Write::write_all(&mut opened, b"a line\n").is_ok() {}
            std::process::exit(3);
        }
        let ended = test_unread(NAME, CHILD, "1", "a line", Timeout::Start).expect("the child ran");
        assert_eq!(ended.code(), Some(3), "{ended}");
    }

    /// Run by itself as its own child, the test says another line than the
    /// one asked for and ends; as itself, it holds that the line never came
    /// and how the child ended, said as a run not followed. Technique: error
    /// guessing.
    #[test]
    #[expect(clippy::disallowed_methods, reason = "the test's streams: no state")]
    fn a_test_that_never_says_its_line_is_said_not_followed_with_its_end() {
        const NAME: &str = "child_output::tests::a_test_that_never_says_its_line_is_said_not_followed_with_its_end";
        if std::env::var_os(CHILD).is_some() {
            let mut opened = std::fs::OpenOptions::new()
                .append(true)
                .open("/dev/stdout")
                .expect("opened");
            std::io::Write::write_all(&mut opened, b"another line\n").expect("written");
            std::process::exit(4);
        }
        let unread = test_unread(NAME, CHILD, "1", "a line", Timeout::Start);
        let said = unread.map_err(|error| atomos_error::said(&error));
        assert!(
            said.as_ref()
                .is_err_and(|said| said.contains("could not be followed")
                    && said.contains("it never said \"a line\", and ended exit status: 4")),
            "{said:?}"
        );
    }

    /// A test binary the system names is run by that name; where it names
    /// none, the test is said not started, and why.
    #[test]
    fn a_test_binary_the_system_names_not_is_the_test_not_started() {
        let program = std::path::PathBuf::from("/a/test-binary");
        assert_eq!(
            started_for("a::test", Ok(program.clone())).expect("named"),
            program
        );
        let refused = started_for::<std::path::PathBuf>(
            "a::test",
            Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        );
        assert!(
            matches!(
                &refused,
                Err(Error::NotStarted { ran, source })
                    if ran == "a::test" && source.kind() == std::io::ErrorKind::NotFound
            ),
            "{refused:?}"
        );
        let said = refused.map_err(|error| atomos_error::said(&error));
        assert!(said.is_err_and(|said| said.starts_with("`a::test` could not be started")));
    }
}
