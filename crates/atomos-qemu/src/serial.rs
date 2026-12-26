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
//!
//! ## Its words, made as each line ends
//!
//! A boot is coloured: systemd writes `Welcome to \e[1m<name>\e[0m!`, and a
//! reader looking for the sentence it *reads* would look for a string with
//! escape sequences in the middle of it. Its whole lines are kept a second
//! time as words ([`plain`], [`Log::words`]), made once as each line ends --
//! a console's escape sequence ends on the line it starts on, so one cut by
//! a read is whole once its line has ended -- so that a look at every write
//! costs what the write brought, never the whole log again. Whether the
//! machine halted ([`HALTED`], [`Log::halted`]) is read in them as they are
//! made: its kernel's last line, after which it says nothing more while
//! QEMU goes on running it.

use std::borrow::Cow;
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Instant;

use atomos_syscall::event::{PollFd, PollFlags, poll_until};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall_process::Errno;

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

/// What Linux says last when the machine halts rather than powers off --
/// `systemctl halt`, or a unit's `FailureAction=halt` -- after which nothing
/// more is said and QEMU, not asked to end, goes on running it.
pub const HALTED: &str = "reboot: System halted";

/// How much of the end of what a machine said is looked at for a prompt it
/// left open, at the least: a line of a console and the escape sequences
/// around it many times over.
pub const OPEN_END: usize = 4096;

/// Why a wait on a serial log ([`Log::until`]) could not go on.
#[derive(Debug, thiserror::Error)]
pub enum Unwatched {
    /// The log, or the kernel's watch of it, cannot be read, or the wait
    /// itself was refused (`poll(2)`).
    #[error("the log cannot be read as it is written")]
    Log(#[source] std::io::Error),
    /// One of the descriptors the wait was told to listen to cannot be read.
    #[error("descriptor {which} of those the wait listens to cannot be read")]
    Told {
        /// Which of them, counted from 0 in the order they were given.
        which: usize,
        /// What the kernel answered.
        #[source]
        source: std::io::Error,
    },
}

/// What the kernel answered the wait itself or a read of the log's watch:
/// the log's, not a descriptor the caller gave.
impl From<Errno> for Unwatched {
    fn from(error: Errno) -> Self {
        Self::Log(error.into())
    }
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
    /// Its whole lines as words ([`plain`]), made as each line ends.
    words: String,
    /// Whether its words hold [`HALTED`].
    halted: bool,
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
            words: String::new(),
            halted: false,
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
        let end = before + end + 1;
        // Looked for from where the words ended, less what of the marker
        // could lie before it: each word is looked at about once.
        let from = self.words.len().saturating_sub(HALTED.len());
        self.words.push_str(&plain(&String::from_utf8_lossy(
            &self.bytes[self.lines..end],
        )));
        self.halted = self.halted
            || self.words.as_bytes()[from..]
                .windows(HALTED.len())
                .any(|window| window == HALTED.as_bytes());
        self.lines = end;
        Ok(true)
    }

    /// Until the log grows, `qemu` -- QEMU's pidfd -- ends, one of `told`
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
    /// [`Unwatched::Told`]: one of `told` cannot be read, which of them and
    /// what the kernel answered; [`Unwatched::Log`]: what the kernel
    /// answered to `poll(2)` or to a read of the watch, or the log cannot be
    /// read.
    pub fn until(
        &mut self,
        qemu: impl AsFd,
        told: &[BorrowedFd<'_>],
        deadline: Instant,
    ) -> Result<Ending, Unwatched> {
        loop {
            let mut asked: Vec<PollFd<'_>> = [
                PollFd::new(&self.written, PollFlags::IN),
                PollFd::new(&qemu, PollFlags::IN),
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
                .enumerate()
                .filter(|(_, (asked, _))| !asked.revents().is_empty())
                .map(|(which, (_, other))| {
                    read_away(*other).map_err(|error| Unwatched::Told {
                        which,
                        source: error.into(),
                    })
                })
                .collect::<Result<Vec<()>, Unwatched>>()?;
            if written {
                read_away(self.written.as_fd())?;
            }
            let before = self.bytes.len();
            self.read().map_err(Unwatched::Log)?;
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

    /// Its whole lines as words, escape sequences and carriage returns
    /// taken out ([`plain`]): what a wait for whole lines looks at.
    #[must_use]
    pub fn words(&self) -> &str {
        &self.words
    }

    /// Whether the machine halted: [`HALTED`] in its words.
    #[must_use]
    pub fn halted(&self) -> bool {
        self.halted
    }

    /// The line it leaves open, after the last line ended, as text.
    #[must_use]
    pub fn open_line(&self) -> Cow<'_, str> {
        self.since(self.lines)
    }

    /// Its end, where a prompt of `length` bytes is left open: the last
    /// [`OPEN_END`] bytes, or four times the prompt where that is more --
    /// so that a look at every write costs no more than they do.
    #[must_use]
    pub fn open_end(&self, length: usize) -> Cow<'_, str> {
        self.since(
            self.bytes
                .len()
                .saturating_sub(OPEN_END.max(length.saturating_mul(4))),
        )
    }
}

/// What a machine said, without the terminal's own half of it: escape
/// sequences gone, carriage returns gone, so a line is a line.
///
/// Two shapes are recognised, because those are the two a Linux console
/// writes: a control sequence, which ends at the first character between `@`
/// and `~`, and an operating-system command, which ends at a bell or at the
/// string terminator `ESC \` -- the one systemd writes after a hyperlink.
/// Every sequence ends where its line ends, the line's end kept: a console's
/// sequence ends on the line it starts on, so the words of what was said
/// are the words of each of its lines one after the other, however a read
/// cut it ([`Log::words`]) -- and a guest that leaves a sequence open
/// takes no line after it with it.
#[must_use]
pub fn plain(said: &str) -> String {
    const ESCAPE: char = '\u{1b}';
    const BELL: char = '\u{7}';

    let mut out = String::with_capacity(said.len());
    let mut characters = said.chars().peekable();
    // An escape read inside a command that it ended, whose own sequence is
    // still to come. A loop rather than a call, because a log is not trusted
    // to be short.
    let mut escaped = false;
    loop {
        let character = if escaped {
            escaped = false;
            ESCAPE
        } else {
            match characters.next() {
                Some(character) => character,
                None => break,
            }
        };
        if character != ESCAPE {
            if character != '\r' {
                out.push(character);
            }
            continue;
        }
        match characters.next() {
            Some('\n') => out.push('\n'),
            Some('[') => {
                for inside in characters.by_ref() {
                    if inside == '\n' {
                        out.push('\n');
                        break;
                    }
                    if ('@'..='~').contains(&inside) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(inside) = characters.next() {
                    if inside == '\n' {
                        out.push('\n');
                        break;
                    }
                    if inside == BELL {
                        break;
                    }
                    if inside == ESCAPE {
                        // `ESC \` ends the command; any other escape ends it
                        // too, and starts a sequence of its own.
                        escaped = characters.next_if_eq(&'\\').is_none();
                        break;
                    }
                }
            }
            // A two-character sequence, or a stray escape at the end: both are
            // one character and it has already been taken.
            _ => {}
        }
    }
    out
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

    use super::{Ending, Log};
    use crate::machine::{Hypervisor, running};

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
    fn qemu() -> Hypervisor {
        running(c"exec sleep 600")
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
        let mut qemu = qemu();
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
        qemu.stopped();
    }

    /// State transition, oracle `pidfd_open(2)`: QEMU's end wakes the wait
    /// at once, what it wrote before it ended read; and a wait after it
    /// ends at once again, whatever its deadline.
    #[test]
    fn qemu_s_end_ends_the_wait_at_once_with_what_it_wrote_read() {
        let (_directory, path, mut log) = made();
        let mut qemu = qemu();
        let (say, written) = writer(&path);
        say.send(b"reboot: Power down\n".to_vec())
            .expect("the writer listens");
        written.recv().expect("written");
        qemu.stopped();
        let began = Instant::now();
        assert_eq!(
            log.until(&qemu, &[], began + bound()).expect("waited"),
            Ending::Ended
        );
        assert!(began.elapsed() < bound(), "woken by the end, not the bound");
        assert_eq!(log.text(), "reboot: Power down\n");
        assert_eq!(
            log.until(&qemu, &[], began + bound()).expect("waited"),
            Ending::Ended
        );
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
        let mut qemu = qemu();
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
        qemu.stopped();
    }

    /// Fault injection, oracle `poll(2)` and `read(2)`: another the wait is
    /// told to listen to that cannot be read -- a directory, ready to
    /// `poll(2)` but refused to `read(2)` -- is said, not waited past, as
    /// that one of them and not as the log.
    #[test]
    fn another_told_that_cannot_be_read_is_said() {
        use std::os::fd::AsFd as _;

        let (directory, _path, mut log) = made();
        let mut qemu = qemu();
        let unreadable = std::fs::File::open(directory.path()).expect("the directory");
        // A first, readable and quiet, beside it: the one refused is named.
        let (quiet, _saying) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        quiet.set_nonblocking(true).expect("not blocking");
        let refused = log
            .until(
                &qemu,
                &[quiet.as_fd(), unreadable.as_fd()],
                Instant::now() + bound(),
            )
            .expect_err("refused");
        assert!(
            matches!(
                &refused,
                super::Unwatched::Told { which: 1, source }
                    if source.kind() == std::io::ErrorKind::IsADirectory
            ),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "descriptor 1 of those the wait listens to cannot be read"
        );
        qemu.stopped();
    }

    /// Equivalence partitioning of a line's end: a line cut by a read is no
    /// line until its end is read, then whole; text that is no UTF-8 is read
    /// with what is not replaced, and with nothing else lost.
    #[test]
    fn a_line_cut_by_a_read_is_a_line_once_its_end_is_read() {
        let (_directory, path, mut log) = made();
        let mut qemu = qemu();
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
        qemu.stopped();
    }

    /// Equivalence partitioning of the whole lines as words: an escape
    /// sequence cut by a read is taken out once its line has ended, a
    /// marker coloured across the cut found whole; the open line is not
    /// among them until it ends, and is the open line meanwhile.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_line_s_words_are_whole_however_its_escape_sequences_were_cut() {
        let (_directory, path, mut log) = made();
        let said = "\u{1b}[0;1;39mWelcome to \u{1b}[0m\u{1b}[1mgw\u{1b}[0m!\r\nlog";
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("the log");
        for piece in said.as_bytes().chunks(3) {
            file.write_all(piece).expect("said");
            log.read().expect("read");
            assert!(!log.words().contains('\u{1b}'), "{:?}", log.words());
        }
        assert_eq!(log.words(), "Welcome to gw!\n");
        assert_eq!(log.open_line(), "log");
        file.write_all(b"in: \n").expect("said");
        assert!(log.read().expect("read"));
        assert_eq!(log.words(), "Welcome to gw!\nlogin: \n");
        assert_eq!(log.open_line(), "");
    }

    /// State transition of the halt: not while its line is open, once its
    /// line has ended -- across the read that cut it -- and for good.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_machine_halted_once_its_kernel_s_last_line_has_ended() {
        let (_directory, path, mut log) = made();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("the log");
        file.write_all(b"[    8.7] reboot: Power down\n[    8.7] reboot: System ")
            .expect("said");
        log.read().expect("read");
        assert!(!log.halted(), "another end, and half the halt");
        file.write_all(b"halted").expect("said");
        log.read().expect("read");
        assert!(!log.halted(), "its line still open");
        file.write_all(b"\r\nafter\n").expect("said");
        log.read().expect("read");
        assert!(log.halted(), "{:?}", log.words());
    }

    /// Boundary values of the open end: a short log is all of it; a long
    /// one its last bytes, more of them for a long prompt.
    /// Verifies: STD-TEST-12
    #[test]
    fn the_open_end_is_the_log_s_last_bytes() {
        let (_directory, path, _log) = made();
        std::fs::write(&path, "login: ").expect("said");
        let log = Log::followed(&path).expect("followed");
        assert_eq!(log.open_end(7), "login: ");
        let said = format!("{}login: ", "x".repeat(2 * super::OPEN_END));
        std::fs::write(&path, &said).expect("said");
        let log = Log::followed(&path).expect("followed");
        assert_eq!(log.open_end(7).len(), super::OPEN_END);
        assert!(log.open_end(7).ends_with("login: "));
        // A prompt of half the open end is looked for in twice the open end.
        assert_eq!(log.open_end(super::OPEN_END / 2).len(), 2 * super::OPEN_END);
    }

    /// Specification of the words, from systemd 257's console: a colour, a
    /// hyperlink and a context marker ended by the string terminator as
    /// well as by a bell, an escape inside a command that starts its own,
    /// a two-character sequence, and an escape cut off at the very end.
    #[test]
    fn what_is_left_is_the_words() {
        use super::plain;

        assert_eq!(
            plain("\u{1b}[0;1;39mWelcome to \u{1b}[0m\u{1b}[1mgw\u{1b}[0m!\r\n"),
            "Welcome to gw!\n"
        );
        assert_eq!(
            plain("start\n\u{1b}]3008;start=x\u{1b}\\login: \u{1b}]8;;file:///\u{1b}\\PROBE done"),
            "start\nlogin: PROBE done"
        );
        assert_eq!(plain("a\u{1b}]0;title\u{1b}[1mb"), "ab");
        assert_eq!(plain("a\u{1b}]0;never ended\u{1b}"), "a");
        assert_eq!(plain("a\u{1b}[6nb"), "ab");
        assert_eq!(plain("a\u{1b}]0;title\u{7}b"), "ab");
        assert_eq!(plain("a\u{1b}=b"), "ab", "a two-character sequence");
        assert_eq!(plain("done\u{1b}"), "done");
        assert_eq!(plain("done\u{1b}["), "done");
        // A sequence left open ends with its line, which stays a line.
        assert_eq!(plain("a\u{1b}[1\nb\n"), "a\nb\n");
        assert_eq!(plain("a\u{1b}]0;title\nb\n"), "a\nb\n");
        assert_eq!(plain("a\u{1b}\nb\n"), "a\nb\n");
        assert_eq!(plain("a\u{1b}]0;t\u{1b}\nb"), "a\nb");
        assert_eq!(
            plain("[    0.000000] Linux version 6.12\n"),
            "[    0.000000] Linux version 6.12\n"
        );
    }

    /// Equivalence partitioning of where reads cut a log: whole, at every
    /// byte, and after each line -- sequences open at a line's end among
    /// what it says. Oracle: [`super::plain`] of all its whole lines at once;
    /// the words do not depend on the reads.
    #[test]
    fn the_words_are_the_same_however_the_log_was_read() {
        let said: &[u8] = b"Welcome \x1b[1mgw\x1b[0m\r\nopen \x1b[1\nafter\n\x1b]0;t\nreboot: \
                            System halted\n\x1b\nlast";
        let whole = super::plain(&String::from_utf8_lossy(&said[..said.len() - 4]));
        assert_eq!(
            whole,
            "Welcome gw\nopen \nafter\n\nreboot: System halted\n\n"
        );
        for cut in [said.len(), 1, 7] {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let path = directory.path().join("serial.log");
            std::fs::write(&path, b"").expect("made");
            let mut log = Log::followed(&path).expect("followed");
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .expect("the log");
            for part in said.chunks(cut) {
                file.write_all(part).expect("written");
                log.read().expect("read");
            }
            assert_eq!(log.words(), whole, "read in parts of {cut}");
            assert!(log.halted(), "read in parts of {cut}");
            assert_eq!(log.open_line(), "last");
        }
    }

    /// Partition: what the kernel answers the wait or the read of the log's
    /// watch is the log's -- never one of the descriptors the caller gave.
    #[test]
    fn what_the_kernel_answers_the_wait_itself_is_the_log_s() {
        let unwatched = super::Unwatched::from(atomos_syscall_process::Errno::NOMEM);
        assert!(
            matches!(&unwatched, super::Unwatched::Log(source) if source.raw_os_error() == Some(12)),
            "{unwatched:?}"
        );
        assert_eq!(
            unwatched.to_string(),
            "the log cannot be read as it is written"
        );
    }

    /// Fault injection: a log that is not there is not followed, saying so.
    #[test]
    fn a_log_that_is_not_there_is_not_followed() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let refused = Log::followed(&directory.path().join("missing.log")).expect_err("missing");
        assert_eq!(refused.kind(), std::io::ErrorKind::NotFound);
    }
}
