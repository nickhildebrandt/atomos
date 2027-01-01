// SPDX-License-Identifier: Apache-2.0

//! What a program a test started tells the test through a named pipe: the
//! test makes the pipe ([`pipe`]) before it starts the program, which
//! writes its word there -- its process's ID, that it has started -- and
//! the test reads it once the program has closed its end ([`told`]). The
//! write is the event the test waits for: no file looked for again after a
//! pause, and no file read half written (CONTRIBUTING.md §5d rule 44).
//!
//! A pipe's open for reading waits until a writer opens it (`fifo(7)`), so
//! the read is made on a thread of its own and waited for within a
//! [`Timeout`]; where the program never writes, that thread stays in its
//! open and ends with the test's process.

use std::io;
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError};

use atomos_syscall::fs::{CWD, FileType, Mode, mknodat};

use crate::timeout::Timeout;

/// A named pipe made at `path`, readable and writable by this user alone,
/// for a program to tell the test its word through.
///
/// # Panics
///
/// Where the kernel refuses to make it -- a file at `path` already, a
/// directory that is not there: a test without its pipe cannot run.
pub fn pipe(path: &Path) {
    mknodat(CWD, path, FileType::Fifo, Mode::from_raw_mode(0o600), 0).expect("a named pipe made");
}

/// What a program wrote to the named pipe at `path` ([`pipe`], made before
/// it started), once it has closed its end, within `within`.
///
/// # Panics
///
/// Where nothing was written and closed within `within`, or the pipe could
/// not be read, saying `what` was waited for.
#[must_use]
pub fn told(what: &str, path: &Path, within: Timeout) -> String {
    let (tell, heard) = mpsc::channel();
    let reading = path.to_owned();
    std::thread::spawn(move || {
        let _ = tell.send(std::fs::read_to_string(reading));
    });
    word(what, within, heard.recv_timeout(within.duration()))
}

/// The word the reading thread `heard` within `within`, or the test failing
/// as it says why: nothing written and closed in time, or the pipe not read.
#[track_caller]
fn word(
    what: &str,
    within: Timeout,
    heard: Result<Result<String, io::Error>, RecvTimeoutError>,
) -> String {
    heard
        .unwrap_or_else(|_| panic!("{what}, not within {within:?}"))
        .unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::sync::mpsc::RecvTimeoutError;

    use super::{pipe, told, word};
    use crate::timeout::Timeout;

    /// State transition of a pipe, oracle `fifo(7)`: made, written by a
    /// writer that opens it after the reader began, closed; what was written
    /// is read whole, and only once the writer closed its end.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_word_written_to_the_pipe_is_told_once_its_writer_closes() {
        let directory = crate::shallow::directory("told").expect("a directory of the test's own");
        let path = directory.path().join("told");
        pipe(&path);
        let writing = path.clone();
        let writer = std::thread::spawn(move || {
            let mut pipe = std::fs::OpenOptions::new()
                .write(true)
                .open(writing)
                .expect("opened for writing once the reader has");
            pipe.write_all(b"4711 ").expect("written");
            pipe.write_all(b"started\n").expect("written");
        });
        assert_eq!(told("the word", &path, Timeout::Answer), "4711 started\n");
        writer.join().expect("the writer ended");
    }

    /// Partition of the failures: a pipe where a file is already, and a word
    /// that cannot be read -- the path a directory -- each said.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_pipe_that_cannot_be_made_or_read_says_so() {
        let directory = crate::shallow::directory("told").expect("a directory of the test's own");
        // Where it lies: a directory itself, not the kit's link to it.
        let taken = directory.place().to_owned();
        let made = std::panic::catch_unwind(|| pipe(&taken)).expect_err("a directory is there");
        assert!(
            made.downcast_ref::<String>()
                .is_some_and(|said| said.contains("a named pipe made")),
            "{made:?}"
        );
        let read = std::panic::catch_unwind(|| told("the word", &taken, Timeout::Answer))
            .expect_err("a directory is no pipe");
        assert!(
            read.downcast_ref::<String>()
                .is_some_and(|said| said.starts_with("the word: ")),
            "{read:?}"
        );
    }

    /// Error guessing, oracle the panic's words: a program that never
    /// writes, or ends with its end unclosed -- the reading thread's word
    /// not heard within the bound -- fails the test saying what was waited
    /// for and for how long.
    /// Verifies: STD-TEST-12
    #[test]
    #[should_panic(expected = "the word, not within Answer")]
    fn a_word_not_heard_within_its_bound_fails_saying_so() {
        let _ = word("the word", Timeout::Answer, Err(RecvTimeoutError::Timeout));
    }
}
