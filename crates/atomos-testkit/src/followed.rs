// SPDX-License-Identifier: Apache-2.0

//! A program a test follows as it says things -- `journalctl --follow` on
//! a guest over one SSH session, a monitor of a bus or a sound server, a
//! command whose progress lines a test waits on -- each line of its
//! standard output handed to the test as it is said, by a reader thread's
//! word on a channel, never looked for again after a pause
//! (CONTRIBUTING.md §5d rule 44).
//!
//! **Why a channel, and why the lines are consumed.** The reader thread
//! sends each line as the program ends it, and the test blocks in
//! `recv_timeout` with the time its bound leaves: the line is the event.
//! A wait takes the lines in the order they were said and answers the first
//! that holds what it waits for; the lines before it are passed over and
//! kept, so that a test waiting for a second occurrence waits again, and a
//! failure shows everything the program said ([`Followed::heard`]).
//!
//! **What the program is told.** Its input is `/dev/null`; what it says on
//! its standard error is kept apart, for a failure to show, and never taken
//! for a line it says. It is killed and reaped when it is dropped.

use std::io::{BufRead as _, BufReader, Read as _};
use std::process::{Child, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::run::Command;
use crate::timeout::{Deadline, Timeout};

/// A program followed line by line.
#[derive(Debug)]
pub struct Followed {
    /// What it is, as a failure names it.
    what: String,
    /// The program.
    child: Child,
    /// Its lines, as the reader thread hands them over; disconnected at the
    /// end of its output.
    lines: Receiver<String>,
    /// Every line it said that a wait took, in order.
    heard: Vec<String>,
    /// What it said on its standard error, by the thread that reads it.
    errors: Arc<Mutex<String>>,
    /// That thread's word that it read them to their end: disconnected as
    /// it ends.
    errors_read: Receiver<()>,
}

impl Followed {
    /// `command` started, followed from its first line: `what` names it in
    /// what a failed wait says.
    ///
    /// # Panics
    ///
    /// Where the program cannot be started.
    #[must_use]
    pub fn started(what: &str, mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| {
                panic!(
                    "{what} could not be started: {}",
                    atomos_error::said(&error)
                )
            });
        let output = child.stdout.take().expect("its output, piped");
        let (sent, lines) = std::sync::mpsc::channel();
        // A line that is not UTF-8 is handed over with what is not
        // replaced, never taken for the output's end.
        std::thread::spawn(move || {
            let mut output = BufReader::new(output);
            let mut line = Vec::new();
            // Until the output ends, or nobody follows it any more.
            while output
                .read_until(b'\n', &mut line)
                .is_ok_and(|read| read > 0)
                && sent.send(ended(&line)).is_ok()
            {
                line.clear();
            }
        });
        let errors = Arc::new(Mutex::new(String::new()));
        let (read_to_its_end, errors_read) = std::sync::mpsc::channel::<()>();
        let mut stderr = child.stderr.take().expect("its errors, piped");
        let kept = Arc::clone(&errors);
        std::thread::spawn(move || {
            let _ended = read_to_its_end;
            let mut said = [0_u8; 4096];
            while let Ok(read @ 1..) = stderr.read(&mut said) {
                kept.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push_str(&String::from_utf8_lossy(&said[..read]));
            }
        });
        Self {
            what: what.to_owned(),
            child,
            lines,
            heard: Vec::new(),
            errors,
            errors_read,
        }
    }

    /// The first line said from the last wait's on that `holds` holds of,
    /// as the program says it, by `deadline`; none where the deadline
    /// passed first, or the program's output ended.
    ///
    /// Its bound is a category, never a bare instant (CONTRIBUTING.md
    /// §5d rule 35): this compiles,
    ///
    /// ```
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::followed::Followed;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |followed: &mut Followed| followed.until(Deadline::after(Timeout::Answer), |_| true);
    /// ```
    ///
    /// and the same with a bare instant in its place does not:
    ///
    /// ```compile_fail
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::followed::Followed;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |followed: &mut Followed| followed.until(Instant::now(), |_| true);
    /// ```
    pub fn until(&mut self, deadline: Deadline, holds: impl FnMut(&str) -> bool) -> Option<String> {
        self.until_by(deadline.instant(), holds)
    }

    /// [`Followed::until`] by any instant: [`Followed::line`]'s bound, and
    /// its tests', which no category is.
    fn until_by(
        &mut self,
        deadline: Instant,
        mut holds: impl FnMut(&str) -> bool,
    ) -> Option<String> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match crate::waited::received_by(&self.lines, left) {
                Ok(line) => {
                    let found = holds(&line);
                    self.heard.push(line.clone());
                    if found {
                        return Some(line);
                    }
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return None,
            }
        }
    }

    /// The first line said from the last wait's on that `holds` holds of,
    /// waited for `within`.
    ///
    /// Its bound is a category, never a bare duration (CONTRIBUTING.md
    /// §5d rule 35): this compiles,
    ///
    /// ```
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::followed::Followed;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |followed: &mut Followed| followed.line("x", Timeout::Answer, |_| true);
    /// ```
    ///
    /// and the same with a bare duration in its place does not:
    ///
    /// ```compile_fail
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::followed::Followed;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |followed: &mut Followed| followed.line("x", Duration::ZERO, |_| true);
    /// ```
    ///
    /// # Panics
    ///
    /// Where no such line is said within `within`, or before the program's
    /// output ended: saying `waited_for`, the bound, and all the program
    /// said, on its output and its standard error.
    pub fn line(
        &mut self,
        waited_for: &str,
        within: Timeout,
        holds: impl FnMut(&str) -> bool,
    ) -> String {
        self.line_by(waited_for, within.duration(), holds)
    }

    /// [`Followed::line`] with a bound of any length: its tests show a
    /// bound of none, which no category is.
    pub(crate) fn line_by(
        &mut self,
        waited_for: &str,
        within: Duration,
        holds: impl FnMut(&str) -> bool,
    ) -> String {
        let deadline = Instant::now() + within;
        self.until_by(deadline, holds).unwrap_or_else(|| {
            panic!(
                "{} said no line of {waited_for} within {within:?}; it said:\n{}\n{}",
                self.what,
                self.heard.join("\n"),
                self.errors()
            )
        })
    }

    /// Every line a wait took, in the order it was said.
    #[must_use]
    pub fn heard(&self) -> &[String] {
        &self.heard
    }

    /// What it said on its standard error so far -- all of it once its
    /// output ended and it has been stopped.
    #[must_use]
    pub fn errors(&self) -> String {
        self.errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Killed and reaped, and what it said on its standard error read to
    /// its end -- waited for an answer's while at most, as a process it
    /// left behind may hold its standard error open.
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = crate::run::reaped(&mut self.child, Timeout::Answer);
        let _ = crate::waited::received(&self.errors_read, Timeout::Answer);
    }
}

/// A line as the program said it, its end -- a newline, and a carriage
/// return before it -- taken off, text that is no UTF-8 replaced.
fn ended(line: &[u8]) -> String {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    String::from_utf8_lossy(line).into_owned()
}

impl Drop for Followed {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::time::{Duration, Instant};

    use super::Followed;
    use crate::timeout::{Deadline, Timeout};

    /// `cat` of the named pipe at `pipe`: the program followed, saying each
    /// line as the test writes it there, its output ended as the test
    /// closes the pipe.
    fn relaying(pipe: &std::path::Path) -> crate::run::Command {
        let mut command = crate::run::command("cat");
        command.arg(pipe);
        command
    }

    /// State transitions of a wait, oracle the program's own order: a line
    /// said while the test waits wakes it, the lines before the one waited
    /// for are passed over and kept, and a second wait goes on from the
    /// first's line; the program's end ends a wait for what it never said,
    /// long before the bound.
    /// Verifies: STD-TEST-12
    #[test]
    fn each_line_is_handed_over_as_it_is_said_and_a_wait_goes_on_from_the_last() {
        let directory =
            crate::shallow::directory("followed").expect("a directory of the test's own");
        let pipe = directory.path().join("said");
        crate::told::pipe(&pipe);
        let mut followed = Followed::started("a stand-in", relaying(&pipe));
        // Opened once `cat` opens it to read (fifo(7)).
        let mut said = std::fs::OpenOptions::new()
            .write(true)
            .open(&pipe)
            .expect("the pipe opened");
        said.write_all(b"first\n").expect("said");
        let bound = Timeout::Answer;
        assert_eq!(
            followed.line("the first", bound, |line| line == "first"),
            "first"
        );
        let saying = std::thread::spawn(move || {
            said.write_all(b"second\nthird\nsecond\n").expect("said");
            said
        });
        let started = Instant::now();
        assert_eq!(
            followed.line("the third", bound, |line| line == "third"),
            "third"
        );
        assert!(
            started.elapsed() < bound.duration(),
            "woken by the line, not the bound"
        );
        assert_eq!(followed.heard(), ["first", "second", "third"]);
        assert_eq!(
            followed.line("the second again", bound, |line| line == "second"),
            "second"
        );
        drop(saying.join().expect("the lines said"));
        let far = Deadline::after(bound);
        assert_eq!(followed.until(far, |_| true), None, "its output ended");
        assert!(!far.passed(), "ended by its end, not the bound");
    }

    /// The breaker of the bound: a line never said fails the wait, which
    /// says what it waited for, the bound, every line and the program's
    /// standard error.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_line_never_said_fails_naming_what_was_waited_for_and_all_that_was_said() {
        let mut followed = Followed::started(
            "a stand-in",
            relaying(std::path::Path::new("/nonexistent/said")),
        );
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            followed.line_by("a line never said", Duration::ZERO, |_| true)
        }))
        .expect_err("never said");
        let message = failed.downcast_ref::<String>().expect("a message").clone();
        assert!(
            message
                .starts_with("a stand-in said no line of a line never said within 0ns; it said:\n"),
            "{message}"
        );
        // Its output's end, its own: what it said on its standard error
        // before it ended is all there once it is stopped.
        assert_eq!(
            followed.until(Deadline::after(Timeout::Answer), |_| true),
            None
        );
        followed.stop();
        assert!(
            followed.errors().contains("/nonexistent/said"),
            "{}",
            followed.errors()
        );
        assert_eq!(followed.heard(), [] as [String; 0]);
    }

    #[test]
    #[should_panic(expected = "a program that is none could not be started")]
    fn a_program_that_cannot_start_fails_the_test() {
        let _ = Followed::started(
            "a program that is none",
            crate::run::command("/nonexistent/program"),
        );
    }
}
