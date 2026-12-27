// SPDX-License-Identifier: Apache-2.0

//! A machine's serial line, followed as QEMU writes its log ([`Log`]): the
//! file held open, each read taking what was appended since the last, and
//! a wait that blocks until the kernel says the log was written or QEMU
//! ended -- never a look again after a pause.
//!
//! ## The kernel's word, twice
//!
//! inotify says each write to the log (`IN_MODIFY`, `inotify(7)`), and
//! QEMU's pidfd is ready to read the moment QEMU ends (`pidfd_open(2)`):
//! [`Log::until`] blocks in one `poll(2)` on both, bounded by a deadline.
//! The watch is made when the log is opened, before anything of it is
//! read, so that no write after a read goes unsaid: a write the last read
//! took already wakes the wait once more and finds nothing new, which is
//! waited past.
//!
//! ## Read on from where it was
//!
//! QEMU appends to the log, which the side that starts it made empty first
//! ([`crate::machine::Machine::started`]): a read takes up where the last
//! ended, and what was read is kept, so that the whole is never read again.
//! Its lines are made as each line ends ([`Log::lines`]): a line reaches
//! the log in more than one write -- a UART's, a byte at a time -- and one
//! read before its end is no line yet.

use std::borrow::Cow;
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Instant;

use atomos_syscall::event::{PollFd, PollFlags, poll_until};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::supervision::Started;

/// What ended a wait on a log ([`Log::until`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The log grew: what was appended is read.
    Grew,
    /// QEMU ended: what it wrote before it did is read, and nothing more is
    /// coming.
    Ended,
    /// Another the wait was told to listen to said something
    /// ([`Log::until`]'s `told`): what it said is read away, and what was
    /// appended to the log meanwhile read too.
    Told,
    /// The deadline came first, nothing appended meanwhile.
    Deadline,
}

/// A machine's serial line's log, followed as QEMU writes it.
#[derive(Debug)]
pub struct Log {
    /// The log.
    path: PathBuf,
    /// The log, open since it was first followed.
    file: File,
    /// Told of each write to it.
    written: OwnedFd,
    /// Everything read from it so far.
    bytes: Vec<u8>,
    /// How many of [`Self::bytes`] are whole lines: up to the end of the
    /// last line ended.
    lines: usize,
}

impl Log {
    /// The log at `path`, followed: watched, opened and read as far as it
    /// is written now. QEMU's log is made before QEMU starts, so it is
    /// there to follow from the start.
    ///
    /// # Errors
    ///
    /// It is not there or cannot be read, or the kernel cannot watch it.
    pub fn followed(path: &Path) -> Result<Self, std::io::Error> {
        let written = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
        inotify::add_watch(&written, path, WatchFlags::MODIFY)?;
        let mut log = Self {
            path: path.to_owned(),
            file: File::open(path)?,
            written,
            bytes: Vec::new(),
            lines: 0,
        };
        log.read()?;
        Ok(log)
    }

    /// Its path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What was appended since the last read, taken in: whether it ended a
    /// line.
    ///
    /// # Errors
    ///
    /// The log cannot be read.
    pub fn read(&mut self) -> Result<bool, std::io::Error> {
        let before = self.bytes.len();
        self.file.read_to_end(&mut self.bytes)?;
        let Some(end) = self
            .appended(before)
            .iter()
            .rposition(|byte| *byte == b'\n')
        else {
            return Ok(false);
        };
        self.lines = before + end + 1;
        Ok(true)
    }

    /// Until the log grows, `qemu` -- QEMU, by its pidfd -- ends, one of `told`
    /// says something, or `deadline` comes, whichever is first, blocked in
    /// one `poll(2)` on them all: what was appended meanwhile read, and
    /// which ended it. Each of `told` is a descriptor that is readable once
    /// something happened that the caller would look at the log for again
    /// -- a counter (`eventfd(2)`) or a socket of datagrams, set not to
    /// block -- and is read away here until nothing is left, so that it
    /// says the same once.
    ///
    /// # Errors
    ///
    /// What the kernel answered to `poll(2)`, to a read of the watch or of
    /// one of `told`, or the log cannot be read.
    pub fn until(
        &mut self,
        qemu: &Started,
        told: &[BorrowedFd<'_>],
        deadline: Instant,
    ) -> Result<Ending, std::io::Error> {
        loop {
            // Reaped, it has no pidfd left: it ended, and what it wrote
            // before is all there is.
            let Some(pidfd) = qemu.pidfd() else {
                self.read()?;
                return Ok(Ending::Ended);
            };
            let mut asked: Vec<PollFd<'_>> = [
                PollFd::new(&self.written, PollFlags::IN),
                PollFd::new(&pidfd, PollFlags::IN),
            ]
            .into_iter()
            .chain(told.iter().map(|other| PollFd::new(other, PollFlags::IN)))
            .collect();
            let ready = poll_until(&mut asked, Some(deadline))?;
            let (written, ended) = (
                !asked[0].revents().is_empty(),
                !asked[1].revents().is_empty(),
            );
            let said = asked[2..]
                .iter()
                .zip(told)
                .filter(|(asked, _)| !asked.revents().is_empty())
                .map(|(_, other)| read_away(*other))
                .collect::<Result<Vec<()>, Errno>>()?;
            if written {
                read_away(self.written.as_fd())?;
            }
            let before = self.bytes.len();
            self.read()?;
            if ended {
                return Ok(Ending::Ended);
            }
            // Told before grown: a word read away is not said again, while
            // what was appended is read either way.
            if !said.is_empty() {
                return Ok(Ending::Told);
            }
            if self.bytes.len() > before {
                return Ok(Ending::Grew);
            }
            if ready == 0 {
                return Ok(Ending::Deadline);
            }
            // Told of a write a read before took already: waited past.
        }
    }

    /// How many bytes were read so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether nothing was read so far.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The bytes read after the first `from`: none where `from` is beyond
    /// them.
    #[must_use]
    pub fn appended(&self, from: usize) -> &[u8] {
        self.bytes.get(from..).unwrap_or_default()
    }

    /// All of it, as text: lossy, as a console carries whatever a driver
    /// sends, and a byte that is no UTF-8 takes nothing else with it.
    #[must_use]
    pub fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes)
    }

    /// What was said after its first `from` bytes, as text.
    #[must_use]
    pub fn since(&self, from: usize) -> Cow<'_, str> {
        String::from_utf8_lossy(self.appended(from))
    }

    /// How many of the bytes read are whole lines: up to the end of the last
    /// line ended -- what grows only when a line ends.
    #[must_use]
    pub fn whole(&self) -> usize {
        self.lines
    }

    /// Its whole lines, as text: up to the end of the last line ended, the
    /// line still being written left out.
    #[must_use]
    pub fn lines(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes[..self.lines])
    }
}

/// What `descriptor` -- inotify's watch, a counter or a socket of
/// datagrams, set not to block -- says, read away until nothing is left:
/// that it said something is all a wait takes from it.
///
/// # Errors
///
/// What the kernel answered to the read but that nothing is left.
fn read_away(descriptor: BorrowedFd<'_>) -> Result<(), Errno> {
    let mut said = [0_u8; 4096];
    loop {
        match atomos_syscall::io::read(descriptor, &mut said) {
            Ok(0) | Err(Errno::AGAIN) => return Ok(()),
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use atomos_syscall_process::supervision::Started;

    use super::{Ending, Log};
    use crate::machine::running;

    /// How long a wait that its event ends is given at the most: far beyond
    /// the moment the event comes (the harness's category, §5d rule 35).
    fn bound() -> Duration {
        atomos_testkit::timeout::Timeout::Answer.duration()
    }

    /// A writer of the log at `path`, played: a thread that appends each
    /// piece it is sent, as QEMU appends what the machine says, and tells
    /// when it has; it ends when its channel does.
    fn writer(path: &std::path::Path) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<()>) {
        let (say, said) = mpsc::channel::<Vec<u8>>();
        let (wrote, written) = mpsc::channel();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .expect("the log");
        std::thread::spawn(move || {
            for piece in said {
                file.write_all(&piece).expect("appended");
                if wrote.send(()).is_err() {
                    return;
                }
            }
        });
        (say, written)
    }

    /// A QEMU that runs until it is stopped.
    fn qemu() -> Started {
        running("exec sleep 600")
    }

    /// A log made empty, as QEMU's is before it starts, and followed.
    fn made() -> (tempfile::TempDir, std::path::PathBuf, Log) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("serial.log");
        std::fs::write(&path, b"").expect("made");
        let log = Log::followed(&path).expect("followed");
        (directory, path, log)
    }

    /// State transition, oracle `inotify(7)`: a write wakes the wait long
    /// before its bound, and what it appended is read once; a write a read
    /// took already is waited past; the deadline with nothing written ends
    /// the wait, said as the deadline.
    #[test]
    fn a_write_wakes_the_wait_and_is_read_once_and_the_deadline_ends_it() {
        let (_directory, path, mut log) = made();
        let qemu = qemu();
        let (say, written) = writer(&path);
        say.send(b"booting\n".to_vec()).expect("the writer listens");
        let began = Instant::now();
        assert_eq!(
            log.until(&qemu, &[], began + bound()).expect("waited"),
            Ending::Grew
        );
        assert!(
            began.elapsed() < bound(),
            "woken by the write, not the bound"
        );
        written.recv().expect("written");
        assert_eq!(log.text(), "booting\n");
        // Written and read before the wait: its word wakes the wait, which
        // finds nothing new and goes on to the deadline.
        say.send(b"login: ".to_vec()).expect("the writer listens");
        written.recv().expect("written");
        assert!(!log.read().expect("read"), "no line ended");
        let short = Duration::from_millis(30);
        let began = Instant::now();
        assert_eq!(
            log.until(&qemu, &[], began + short).expect("waited"),
            Ending::Deadline
        );
        assert!(began.elapsed() >= short, "{:?}", began.elapsed());
        assert_eq!(log.text(), "booting\nlogin: ");
        assert_eq!(log.len(), 15);
        assert!(!log.is_empty());
    }

    /// State transition, oracle `pidfd_open(2)`: QEMU's end, its pidfd
    /// readable before it is reaped, ends the wait at once, what it wrote
    /// before it ended read; and a wait once it is reaped, no pidfd
    /// left, ends at once again, whatever its deadline.
    #[test]
    fn qemu_s_end_ends_the_wait_at_once_with_what_it_wrote_read() {
        let (_directory, path, mut log) = made();
        let mut qemu = qemu();
        let (say, written) = writer(&path);
        say.send(b"reboot: Power down\n".to_vec())
            .expect("the writer listens");
        written.recv().expect("written");
        qemu.kill();
        // Its end come, and it not reaped: its pidfd readable, as QEMU's is
        // the moment it ends.
        let pidfd = qemu.pidfd().expect("killed, not reaped");
        assert_eq!(
            atomos_syscall_process::process::ended_by(pidfd, Instant::now() + bound()),
            Ok(true)
        );
        let began = Instant::now();
        assert_eq!(
            log.until(&qemu, &[], began + bound()).expect("waited"),
            Ending::Ended
        );
        assert!(began.elapsed() < bound(), "woken by the end, not the bound");
        assert_eq!(log.text(), "reboot: Power down\n");
        qemu.waited().expect("reaped");
        assert!(qemu.pidfd().is_none(), "reaped");
        assert_eq!(
            log.until(&qemu, &[], began + bound()).expect("waited"),
            Ending::Ended
        );
        assert!(began.elapsed() < bound(), "no pidfd waited on");
    }

    /// State transition, oracle `poll(2)` and `unix(7)`: another the wait
    /// is told to listen to -- a socket of datagrams, as the provider's
    /// concentrator says a session's frames by -- wakes it, its datagrams
    /// read away, so that the next wait goes on to its deadline; a write of
    /// the log beside it is read, and the word said first, as it is said
    /// only once.
    #[test]
    fn another_told_wakes_the_wait_and_is_read_away() {
        use std::os::fd::AsFd as _;

        let (_directory, path, mut log) = made();
        let qemu = qemu();
        let (said, saying) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        said.set_nonblocking(true).expect("not blocking");
        saying.send(b"a frame").expect("sent");
        saying.send(b"another").expect("sent");
        let began = Instant::now();
        assert_eq!(
            log.until(&qemu, &[said.as_fd()], began + bound())
                .expect("waited"),
            Ending::Told
        );
        assert!(
            began.elapsed() < bound(),
            "woken by the word, not the bound"
        );
        let short = Duration::from_millis(30);
        let began = Instant::now();
        assert_eq!(
            log.until(&qemu, &[said.as_fd()], began + short)
                .expect("waited"),
            Ending::Deadline,
            "read away"
        );
        let (say, written) = writer(&path);
        say.send(b"up\n".to_vec()).expect("the writer listens");
        written.recv().expect("written");
        saying.send(b"a frame").expect("sent");
        assert_eq!(
            log.until(&qemu, &[said.as_fd()], Instant::now() + bound())
                .expect("waited"),
            Ending::Told
        );
        assert_eq!(log.text(), "up\n", "the write beside it read too");
    }

    /// Fault injection, oracle `poll(2)` and `read(2)`: another the wait is
    /// told to listen to that cannot be read -- a directory, ready to
    /// `poll(2)` but refused to `read(2)` -- is said, not waited past.
    #[test]
    fn another_told_that_cannot_be_read_is_said() {
        use std::os::fd::AsFd as _;

        let (directory, _path, mut log) = made();
        let qemu = qemu();
        let unreadable = std::fs::File::open(directory.path()).expect("the directory");
        assert_eq!(
            log.until(&qemu, &[unreadable.as_fd()], Instant::now() + bound())
                .expect_err("refused")
                .kind(),
            std::io::ErrorKind::IsADirectory
        );
    }

    /// Equivalence partitioning of a line's end: a line cut by a read is no
    /// line until its end is read, then whole; text that is no UTF-8 is read
    /// with what is not replaced, and with nothing else lost.
    #[test]
    fn a_line_cut_by_a_read_is_a_line_once_its_end_is_read() {
        let (_directory, path, mut log) = made();
        let (say, written) = writer(&path);
        for (piece, ends) in [
            (b"TESTD summary".as_slice(), false),
            (b" 72\nlog".as_slice(), true),
            (b"in: \xff".as_slice(), false),
        ] {
            say.send(piece.to_vec()).expect("the writer listens");
            written.recv().expect("written");
            assert_eq!(log.read().expect("read"), ends, "{piece:?}");
        }
        assert_eq!(log.lines(), "TESTD summary 72\n");
        assert_eq!(log.whole(), 17);
        assert_eq!(log.text(), "TESTD summary 72\nlogin: \u{fffd}");
        assert_eq!(log.since(17), "login: \u{fffd}");
        assert_eq!(log.appended(log.len()), b"");
        assert_eq!(log.since(usize::MAX), "");
        assert_eq!(log.path(), path);
    }

    /// Fault injection: a log that is not there is not followed, saying so.
    #[test]
    fn a_log_that_is_not_there_is_not_followed() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let refused = Log::followed(&directory.path().join("missing.log")).expect_err("missing");
        assert_eq!(refused.kind(), std::io::ErrorKind::NotFound);
    }
}
