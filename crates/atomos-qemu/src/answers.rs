// SPDX-License-Identifier: Apache-2.0

//! A machine's test daemon's answers, as they arrive on their own port
//! ([`crate::machine::ANSWERS_PORT`]; docs/boot/testd.md, "Its answers on a
//! port of their own"): read from the moment the machine starts by a thread
//! of their own, kept whole and in order -- in memory, and in a log beside
//! the machine's serial log -- and waited for as each line arrives.
//!
//! ## One reader for both sides
//!
//! `atomos test` and the acceptance tests' harness each start a machine and
//! each read what its daemon answered (§5: neither knows the other). The
//! console carries the boot's own words and is no record of the answers:
//! systemd's serial getty resets the terminal and flushes what the line
//! still held to send while the daemon answers, and lines were lost and
//! torn there (flakemends, 2026-12-25). The daemon writes every line it says
//! to its port as well, which no other program writes to; this is the one
//! reader of it both sides use.
//!
//! ## Read for the machine's life
//!
//! The port's socket is connected once QEMU listens on it, a moment after
//! QEMU starts and long before the daemon does -- and the daemon's writes
//! wait for it all the same, as virtio's console holds a write back while
//! its host end is not connected -- and read for as long as QEMU holds it:
//! a port nobody reads holds the daemon back, and a reader that came and went would lose what
//! arrived between. Its end -- QEMU's end, which closes the socket -- ends
//! every wait at once. What a line is and what a round adds up to is
//! `atomos-test-world`'s; this reader keeps lines.

use std::fs::File;
use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// A machine's answers, read as they arrive.
#[derive(Debug, Clone)]
pub struct Answers {
    heard: Arc<Heard>,
    log: PathBuf,
}

/// What arrived so far, and the word that more did.
#[derive(Debug, Default)]
struct Heard {
    state: Mutex<State>,
    /// Told each time a line arrives, and when the port ends.
    arrived: Condvar,
}

/// What arrived so far.
#[derive(Debug, Default)]
struct State {
    /// Every whole line, each with its newline.
    lines: String,
    /// What arrived after the last whole line.
    partial: Vec<u8>,
    /// How the port ended, once it did.
    ended: Option<Ended>,
}

/// How a machine's answers port ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// Its other end closed it: QEMU ended.
    Closed,
    /// A read of it or a write of its log failed, and why.
    Failed(String),
}

/// What a wait for answers came to ([`Answers::awaited`]): every whole line
/// that arrived by then, and which of its ends ended it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Awaited {
    /// What arrived was enough.
    Enough(String),
    /// The port ended first, as [`Ended`] says: nothing more is coming.
    Ended(String, Ended),
    /// The deadline came first.
    Waited(String),
}

impl Awaited {
    /// Every whole line that arrived, however the wait ended.
    #[must_use]
    pub fn heard(self) -> String {
        match self {
            Self::Enough(heard) | Self::Ended(heard, _) | Self::Waited(heard) => heard,
        }
    }
}

impl Answers {
    /// The answers arriving on `port`, the machine's answers port,
    /// connected: read from now on by a thread of their own, each byte
    /// written to `log` as it arrives -- made anew -- and every whole line
    /// kept.
    ///
    /// # Errors
    ///
    /// `log` cannot be made.
    pub fn read(port: UnixStream, log: &Path) -> Result<Self, std::io::Error> {
        let file = File::create(log)?;
        let heard = Arc::new(Heard::default());
        let reading = Arc::clone(&heard);
        std::thread::spawn(move || reading.read_out(port, file));
        Ok(Self {
            heard,
            log: log.to_owned(),
        })
    }

    /// The log every byte that arrived is written to.
    #[must_use]
    pub fn log(&self) -> &Path {
        &self.log
    }

    /// Every whole line that arrived so far, in order, each with its
    /// newline.
    #[must_use]
    pub fn heard(&self) -> String {
        self.heard.lock().lines.clone()
    }

    /// How the port ended, where it has.
    #[must_use]
    pub fn ended(&self) -> Option<Ended> {
        self.heard.lock().ended.clone()
    }

    /// Wait until `enough` is true of every whole line that arrived, the
    /// port ends, or `deadline` comes, whichever is first: woken as each
    /// line arrives and as the port ends, never looking again after a
    /// pause.
    pub fn awaited(&self, deadline: Instant, mut enough: impl FnMut(&str) -> bool) -> Awaited {
        let mut state = self.heard.lock();
        loop {
            if enough(&state.lines) {
                return Awaited::Enough(state.lines.clone());
            }
            if let Some(ended) = &state.ended {
                return Awaited::Ended(state.lines.clone(), ended.clone());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Awaited::Waited(state.lines.clone());
            }
            state = self
                .heard
                .arrived
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

impl Heard {
    /// What arrived, whatever a thread did that held it last: it is whole
    /// after every change.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Read `port` to its end, writing each byte to `log` and keeping each
    /// whole line: the reader's thread.
    fn read_out(&self, mut port: impl std::io::Read, mut log: File) {
        let mut buffer = vec![0; 64 * 1024];
        let ended = loop {
            let read = match port.read(&mut buffer) {
                Ok(0) => break Ended::Closed,
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    break Ended::Failed(format!(
                        "reading the port: {}",
                        atomos_error::said(&error)
                    ));
                }
            };
            let arrived = &buffer[..read];
            if let Err(error) = log.write_all(arrived) {
                break Ended::Failed(format!("writing its log: {}", atomos_error::said(&error)));
            }
            let mut state = self.lock();
            state.partial.extend_from_slice(arrived);
            if let Some(end) = state.partial.iter().rposition(|byte| *byte == b'\n') {
                let whole: Vec<u8> = state.partial.drain(..=end).collect();
                state.lines.push_str(&String::from_utf8_lossy(&whole));
                self.arrived.notify_all();
            }
        };
        self.lock().ended = Some(ended);
        self.arrived.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    use super::{Answers, Awaited, Ended};

    /// A machine's port stood in for by one end of a pair, the other
    /// written by the test: its answers, read, and their log's directory.
    fn reading() -> (Answers, UnixStream, tempfile::TempDir) {
        let directory = tempfile::Builder::new()
            .prefix("atomos-qemu-answers-")
            .tempdir()
            .expect("a directory of the test's own");
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let answers =
            Answers::read(ours, &directory.path().join("answers.log")).expect("its log is made");
        (answers, theirs, directory)
    }

    /// A port read as the kernel hands it over: each piece in turn, then
    /// its end.
    struct Pieces(std::collections::VecDeque<std::io::Result<&'static [u8]>>);

    impl std::io::Read for Pieces {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let Some(piece) = self.0.pop_front() else {
                return Ok(0);
            };
            let piece = piece?;
            buffer
                .get_mut(..piece.len())
                .expect("room for the piece")
                .copy_from_slice(piece);
            Ok(piece.len())
        }
    }

    /// Verifies: REQ-TEST-845. Technique: fault-injection, boundary.
    /// Oracle: specification (a line whole only once its end arrived, a
    /// read interrupted read again, a read that failed the port's end).
    #[test]
    fn a_line_in_pieces_is_heard_whole_and_a_failed_read_ends_the_port() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = std::fs::File::create(directory.path().join("answers.log")).expect("made");
        let heard = super::Heard::default();
        heard.read_out(
            Pieces(
                [
                    Ok(&b"TESTD round"[..]),
                    Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
                    Ok(&b" 1\nTESTD ok"[..]),
                    Err(std::io::Error::other("the port went away")),
                ]
                .into(),
            ),
            log,
        );
        let state = heard.lock();
        assert_eq!(state.lines, "TESTD round 1\n");
        assert_eq!(
            state.ended,
            Some(Ended::Failed(
                "reading the port: the port went away".to_owned()
            ))
        );
        assert_eq!(
            std::fs::read(directory.path().join("answers.log")).expect("its log"),
            b"TESTD round 1\nTESTD ok"
        );
    }

    /// A deadline far enough off that only a hang meets it.
    fn hung() -> Instant {
        Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration()
    }

    /// Verifies: REQ-TEST-845. Technique: scenario. Oracle: specification
    /// (whole lines, in order, every byte logged).
    #[test]
    fn whole_lines_are_heard_in_order_as_they_arrive_and_every_byte_is_logged() {
        let (answers, mut machine, _directory) = reading();
        machine
            .write_all(b"TESTD round 1\nTESTD ok a:1 [a:1]\nTESTD ok a:")
            .expect("written");
        let heard = answers
            .awaited(hung(), |heard| heard.ends_with("[a:1]\n"))
            .heard();
        assert_eq!(heard, "TESTD round 1\nTESTD ok a:1 [a:1]\n", "no half line");
        // A writer one line at a time from a thread of its own: each wait
        // ends as its line arrives.
        let writer = std::thread::spawn(move || {
            machine.write_all(b"2 [a:2]\n").expect("written");
            for n in 3..=200 {
                machine
                    .write_all(format!("TESTD ok a:{n} [a:{n}]\n").as_bytes())
                    .expect("written");
            }
            machine
                .write_all(b"TESTD summary 200 answered, 0 failed, 0 elsewhere, 0 unbuilt\n")
                .expect("written");
            machine
        });
        let awaited = answers.awaited(hung(), |heard| heard.contains("TESTD summary "));
        let Awaited::Enough(heard) = awaited else {
            panic!("{awaited:?}")
        };
        let lines: Vec<&str> = heard.lines().collect();
        assert_eq!(lines.len(), 202);
        for (n, line) in lines[1..201].iter().enumerate() {
            assert_eq!(*line, format!("TESTD ok a:{} [a:{}]", n + 1, n + 1));
        }
        // QEMU's end, as its socket ends: shut, which no copy of the
        // descriptor a process forked meanwhile keeps open (§5d rule 42).
        writer
            .join()
            .expect("the writer")
            .shutdown(std::net::Shutdown::Both)
            .expect("shut");
        assert_eq!(
            answers.awaited(hung(), |_| false),
            Awaited::Ended(answers.heard(), Ended::Closed)
        );
        assert_eq!(
            std::fs::read_to_string(answers.log()).expect("its log"),
            answers.heard()
        );
    }

    /// Verifies: REQ-TEST-845. Technique: fault-injection, boundary-value.
    /// Oracle: specification (the port's end and the deadline end a wait).
    #[test]
    fn a_port_closed_midway_ends_the_wait_with_its_whole_lines_and_a_deadline_ends_one_too() {
        let (answers, mut machine, _directory) = reading();
        assert_eq!(
            answers.awaited(Instant::now(), |_| false),
            Awaited::Waited(String::new()),
            "a deadline passed already: what arrived, nothing"
        );
        assert_eq!(answers.ended(), None);
        machine
            .write_all(b"TESTD round 1\nTESTD ok a:1 [a")
            .expect("written");
        machine.shutdown(std::net::Shutdown::Both).expect("shut");
        let awaited = answers.awaited(hung(), |heard| heard.contains("TESTD summary "));
        assert_eq!(
            awaited,
            Awaited::Ended("TESTD round 1\n".to_owned(), Ended::Closed)
        );
        assert_eq!(awaited.heard(), "TESTD round 1\n");
        assert_eq!(answers.ended(), Some(Ended::Closed));
        // The half line is in the log all the same: what QEMU wrote last.
        assert_eq!(
            std::fs::read_to_string(answers.log()).expect("its log"),
            "TESTD round 1\nTESTD ok a:1 [a"
        );
    }

    /// Verifies: REQ-TEST-845. Technique: fault-injection. Oracle:
    /// specification.
    #[test]
    fn a_log_that_cannot_be_made_is_refused_and_one_that_stops_taking_bytes_ends_the_port() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-qemu-answers-")
            .tempdir()
            .expect("a directory of the test's own");
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        assert!(Answers::read(ours, &directory.path().join("no/such/answers.log")).is_err());
        // A log on a device that takes no byte: the reader ends, saying why.
        let (ours, mut machine) = UnixStream::pair().expect("a pair");
        let answers = Answers::read(ours, std::path::Path::new("/dev/full")).expect("opened");
        machine.write_all(b"TESTD round 1\n").expect("written");
        match answers.awaited(hung(), |_| false) {
            Awaited::Ended(heard, Ended::Failed(why)) => {
                assert_eq!(heard, "");
                assert!(why.starts_with("writing its log: "), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }
}
