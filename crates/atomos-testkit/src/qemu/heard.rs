// SPDX-License-Identifier: Apache-2.0

//! What a machine said on its serial line, read as QEMU appends to its
//! log: each read takes only what was appended since the last, from the
//! file held open, so that a wait woken by each of QEMU's writes -- a
//! UART's, a byte at a time -- reads each byte once, and looks at the whole
//! only when a line has ended. It depends on nothing of the test kit's: the
//! wait that wakes it is the caller's.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// What a machine said on its serial line, as read so far.
#[derive(Debug)]
pub(crate) struct Heard {
    /// The log.
    path: PathBuf,
    /// The log, open once QEMU has made it.
    file: Option<std::fs::File>,
    /// Everything read from it so far.
    bytes: Vec<u8>,
    /// Its whole lines as words ([`plain`]), made as each line ends: a
    /// console's escape sequence ends on the line it starts on, so one cut
    /// by a read is whole once its line has ended.
    lines: String,
    /// How many of [`Self::bytes`] [`Self::lines`] holds, up to the end of
    /// the last line ended.
    plained: usize,
}

/// How much of the end of what a machine said is looked at for a prompt it
/// left open, at the least: a line of a console and the escape sequences
/// around it many times over.
const OPEN_END: usize = 4096;

impl Heard {
    /// The log at `path`, read as far as it is written now.
    ///
    /// # Panics
    ///
    /// Where the log is there and cannot be read.
    pub(crate) fn of(path: &Path) -> Self {
        let mut heard = Self {
            path: path.to_owned(),
            file: None,
            bytes: Vec::new(),
            lines: String::new(),
            plained: 0,
        };
        heard.read();
        heard
    }

    /// What was appended since the last read, taken in: whether it ended a
    /// line.
    ///
    /// # Panics
    ///
    /// Where the log is there and cannot be read.
    pub(crate) fn read(&mut self) -> bool {
        if self.file.is_none() {
            self.file = std::fs::File::open(&self.path).ok();
        }
        let Some(file) = &mut self.file else {
            return false;
        };
        let before = self.bytes.len();
        std::io::Read::read_to_end(file, &mut self.bytes).expect("the serial line's log read");
        let Some(end) = self
            .appended(before)
            .iter()
            .rposition(|byte| *byte == b'\n')
        else {
            return false;
        };
        let end = before + end + 1;
        self.lines.push_str(&plain(&String::from_utf8_lossy(
            &self.bytes[self.plained..end],
        )));
        self.plained = end;
        true
    }

    /// Its whole lines as words, escape sequences and carriage returns
    /// taken out ([`plain`]): what a wait for whole lines looks at.
    pub(crate) fn lines(&self) -> &str {
        &self.lines
    }

    /// Until a line is ended, read as the log is written, by `deadline`:
    /// `more` says by a deadline whether the log was written to -- false
    /// where it was not by then, or its writer ended. False where no line
    /// was ended by then, all that was written read.
    pub(crate) fn line_ended(
        &mut self,
        mut more: impl FnMut(Instant) -> bool,
        deadline: Instant,
    ) -> bool {
        loop {
            if !more(deadline) {
                self.read();
                return false;
            }
            if self.read() {
                return true;
            }
        }
    }

    /// The line it leaves open, after the last line ended, as text.
    pub(crate) fn open_line(&self) -> Cow<'_, str> {
        self.since(self.plained)
    }

    /// How many bytes were read so far.
    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    /// The bytes read after the first `from`.
    pub(crate) fn appended(&self, from: usize) -> &[u8] {
        self.bytes.get(from..).unwrap_or_default()
    }

    /// All of it, as text: lossy, as a console carries whatever a driver
    /// sends.
    pub(crate) fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes)
    }

    /// What was said after its first `from` bytes, as text.
    pub(crate) fn since(&self, from: usize) -> Cow<'_, str> {
        String::from_utf8_lossy(self.appended(from))
    }

    /// Its end, where a prompt of `length` bytes is left open: the last
    /// [`OPEN_END`] bytes, or four times the prompt where that is more --
    /// so that a look at every write costs no more than they do.
    pub(crate) fn open_end(&self, length: usize) -> Cow<'_, str> {
        self.since(
            self.bytes
                .len()
                .saturating_sub(OPEN_END.max(length.saturating_mul(4))),
        )
    }
}

/// What a machine said, without the terminal's own half of it.
///
/// A boot is coloured: systemd writes `Welcome to \e[1m<name>\e[0m!`, and a
/// test asserting on the sentence it *reads* would be asserting on a string
/// with escape sequences in the middle of it. What is left here is the words —
/// escape sequences gone, carriage returns gone, so a line is a line.
///
/// Two shapes are recognised, because those are the two a Linux console
/// writes: a control sequence, which ends at the first character between `@`
/// and `~`, and an operating-system command, which ends at a bell or at the
/// string terminator `ESC \` -- the one systemd writes after a hyperlink.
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
            Some('[') => {
                for inside in characters.by_ref() {
                    if ('@'..='~').contains(&inside) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(inside) = characters.next() {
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

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::{Heard, OPEN_END};

    /// State transitions of the reader: a log not made yet reads as
    /// nothing; what is appended is read once, and says whether it ended a
    /// line; text that is no UTF-8 is read with what is not replaced.
    /// Verifies: STD-TEST-12
    #[test]
    fn what_is_appended_is_read_once_and_says_whether_it_ended_a_line() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("serial.log");
        let mut heard = Heard::of(&path);
        assert!(!heard.read(), "no log, nothing read");
        assert_eq!(heard.len(), 0);
        std::fs::write(&path, "booting\nlog").expect("said");
        assert!(heard.read(), "a line ended");
        let mut log = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("the log");
        std::io::Write::write_all(&mut log, b"in: \xff").expect("said");
        assert!(!heard.read(), "no line ended");
        assert_eq!(heard.text(), "booting\nlogin: \u{fffd}");
        assert_eq!(heard.since(8), "login: \u{fffd}");
        assert_eq!(heard.appended(heard.len()), b"");
        assert_eq!(heard.since(usize::MAX), "");
        assert!(!heard.read(), "nothing more");
    }

    /// Decision table of a wait for a line's end: a write that ends no line
    /// is read and waited past; one that ends one ends the wait; no more by
    /// the deadline ends it false, with what came read.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_wait_for_a_line_s_end_reads_past_what_ends_none() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("serial.log");
        std::fs::write(&path, "").expect("made");
        let mut heard = Heard::of(&path);
        let pieces = ["Pass", "word: \n", "late"];
        let mut written = 0;
        assert!(heard.line_ended(
            |_| {
                let mut log = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .expect("the log");
                std::io::Write::write_all(&mut log, pieces[written].as_bytes()).expect("said");
                written += 1;
                true
            },
            Instant::now()
        ));
        assert_eq!(written, 2, "woken twice, the first ending no line");
        std::fs::write(&path, "Password: \nlate").expect("said");
        assert!(!heard.line_ended(|_| false, Instant::now()));
        assert_eq!(heard.text(), "Password: \nlate");
    }

    /// Equivalence partitioning of the whole lines as words: an escape
    /// sequence cut by a read is taken out once its line has ended, a
    /// marker coloured across the cut found whole; the open line is not
    /// among them until it ends.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_line_s_words_are_whole_however_its_escape_sequences_were_cut() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("serial.log");
        let said = "\u{1b}[0;1;39mWelcome to \u{1b}[0m\u{1b}[1mgw\u{1b}[0m!\r\nlog";
        let mut heard = Heard::of(&path);
        let mut log = std::fs::File::create(&path).expect("the log");
        for piece in said.as_bytes().chunks(3) {
            std::io::Write::write_all(&mut log, piece).expect("said");
            heard.read();
            assert!(!heard.lines().contains('\u{1b}'), "{:?}", heard.lines());
        }
        assert_eq!(heard.lines(), "Welcome to gw!\n");
        std::io::Write::write_all(&mut log, b"in: \n").expect("said");
        assert!(heard.read());
        assert_eq!(heard.lines(), "Welcome to gw!\nlogin: \n");
    }

    /// Boundary values of the open end: a short log is all of it; a long
    /// one its last bytes, more of them for a long prompt.
    /// Verifies: STD-TEST-12
    #[test]
    fn the_open_end_is_the_log_s_last_bytes() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("serial.log");
        std::fs::write(&path, "login: ").expect("said");
        let heard = Heard::of(&path);
        assert_eq!(heard.open_end(7), "login: ");
        let long = format!("{}login: ", "x".repeat(2 * OPEN_END));
        std::fs::write(&path, &long).expect("said");
        let heard = Heard::of(&path);
        assert_eq!(heard.open_end(7).len(), OPEN_END);
        assert!(heard.open_end(7).ends_with("login: "));
        // A prompt of half the open end is looked for in twice the open end.
        assert_eq!(heard.open_end(OPEN_END / 2).len(), 2 * OPEN_END);
    }
}
