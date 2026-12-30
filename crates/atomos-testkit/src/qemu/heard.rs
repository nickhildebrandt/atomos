// SPDX-License-Identifier: Apache-2.0

//! What a machine said on its serial line, read as QEMU appends to its
//! log: each read takes only what was appended since the last, from the
//! file held open, so that a wait woken by each of QEMU's writes -- a
//! UART's, a byte at a time -- reads each byte once, and looks at the whole
//! only when a line has ended. The wait that wakes it is the caller's.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use super::plain;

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

#[cfg(test)]
mod tests {
    use std::io::BufRead as _;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use atomos_syscall::fs::inotify::WatchFlags;

    use super::{Heard, OPEN_END};
    use crate::qemu::tests::{failed_saying, kernel_started, running_having_said, transcribed};
    use crate::qemu::{plain, stopped};

    /// `bytes` said after what the log at `path` holds, as QEMU appends.
    fn said_more(path: &std::path::Path, bytes: &[u8]) {
        atomos_append::Log::open(path)
            .and_then(|mut log| log.append(bytes))
            .expect("said");
    }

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
        said_more(&path, b"in: \xff");
        assert!(!heard.read(), "no line ended");
        assert_eq!(heard.text(), "booting\nlogin: \u{fffd}");
        assert_eq!(heard.since(8), "login: \u{fffd}");
        assert_eq!(heard.appended(heard.len()), b"");
        assert_eq!(heard.since(usize::MAX), "");
        assert!(!heard.read(), "nothing more");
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

    /// `pieces` appended to the log at `serial`, each by a write of its own,
    /// by a thread of its own, once `begun` says so.
    fn said_when(
        serial: &Path,
        pieces: &'static [&'static str],
        begun: std::sync::mpsc::Receiver<()>,
    ) -> std::thread::JoinHandle<()> {
        let serial = serial.to_owned();
        std::thread::spawn(move || {
            begun.recv().expect("told to say it");
            let mut log = atomos_append::Log::open(&serial).expect("the log");
            for piece in pieces {
                log.append(piece.as_bytes()).expect("said");
            }
        })
    }

    /// [`said_when`], once a wait has opened the log to read it (`IN_OPEN`,
    /// inotify(7)): after the wait's watch is made, as each wait of a
    /// machine makes its watch before it opens the log.
    fn said_while_waited(
        serial: &Path,
        pieces: &'static [&'static str],
    ) -> std::thread::JoinHandle<()> {
        let opened = crate::watched::Watch::on(serial, WatchFlags::OPEN).expect("the log is there");
        let (begun, waiting) = std::sync::mpsc::channel();
        let saying = said_when(serial, pieces, waiting);
        std::thread::spawn(move || {
            let patience = crate::timeout::Timeout::Answer.duration();
            assert!(
                opened.awaited(Instant::now() + patience),
                "no wait opened the log within {patience:?}"
            );
            begun.send(()).expect("the writer waits");
            saying.join().expect("said");
        })
    }

    /// State transitions of the waits on what a machine says, oracle
    /// `inotify(7)`: a line QEMU writes while the wait waits wakes it, and
    /// the wait answers with it, long before its bound -- written in two
    /// pieces, the first of which ends no line; a wait for what is never
    /// said fails at its bound with what was said by then; a prompt left
    /// open wakes a wait for it.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_line_said_while_a_test_waits_wakes_its_wait() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let machine = running_having_said(temporary.path(), "booting\n");
        // Said once the wait has looked a first time, so that the line's
        // end, not a first look, is what it finds.
        let (begun, waiting) = std::sync::mpsc::channel();
        let writer = said_when(&machine.serial, &["Reached tar", "get basic\n"], waiting);
        let bound = crate::timeout::Timeout::Boot.duration();
        let started = Instant::now();
        let looks = std::cell::Cell::new(0);
        let said = machine.waiting_for("Reached target basic", bound, |said| {
            looks.set(looks.get() + 1);
            if looks.get() == 1 {
                begun.send(()).expect("the writer waits");
            }
            said.contains("Reached target basic")
        });
        assert_eq!(said.console(), "booting\nReached target basic\n");
        assert_eq!(looks.get(), 2, "looked at first and once the line ended");
        assert!(
            started.elapsed() < bound,
            "woken by the line, not the bound"
        );
        writer.join().expect("the writer ended");
        let told = failed_saying(|| machine.until(&["never said"], Duration::ZERO));
        assert!(
            told.ends_with("within 0ns; the last 2 of its 2 lines:\nbooting\nReached target basic"),
            "{told}"
        );
        // A prompt the machine leaves open, as its password agent does.
        let writer = said_while_waited(&machine.serial, &["Passphrase: "]);
        assert!(
            machine
                .until_asked("Passphrase: ", &[], bound)
                .ends_with("Passphrase: "),
            "woken by the prompt"
        );
        writer.join().expect("the writer ended");
        assert!(
            started.elapsed() < bound,
            "woken by the prompt, not the bound"
        );
        // Or a line among those it may say instead.
        let writer = said_while_waited(&machine.serial, &["\nlogin incorrect\n"]);
        assert!(
            machine
                .until_asked("Password: ", &["login incorrect"], bound)
                .ends_with("login incorrect\n"),
            "woken by the line"
        );
        writer.join().expect("the writer ended");
        assert!(
            started.elapsed() < bound,
            "woken by the line, not the bound"
        );
    }

    /// State transitions of a text counted on the open line: a prompt left
    /// open and said a second time while the wait waits, in two writes of
    /// which only the second brings its last byte, is counted, escape
    /// sequences taken out, long before the bound; a count never reached
    /// fails at QEMU's end, saying so with the last lines.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_prompt_said_again_on_the_open_line_is_counted_as_it_is_said() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = running_having_said(temporary.path(), "\u{1b}[1mPassphrase:\u{1b}[0m \n");
        let writer = said_while_waited(&machine.serial, &["wrong\nPass", "phrase: "]);
        let bound = crate::timeout::Timeout::Boot.duration();
        let started = Instant::now();
        assert_eq!(
            machine.until_said("Passphrase: ", 2, bound),
            "Passphrase: \nwrong\nPassphrase: "
        );
        assert!(
            started.elapsed() < bound,
            "woken by the prompt, not the bound"
        );
        writer.join().expect("the writer ended");
        stopped(&mut machine.guest);
        let told = failed_saying(|| machine.until_said("Passphrase: ", 3, bound));
        assert!(
            told.starts_with("the machine did not say \"Passphrase: \" 3 times before QEMU ended;"),
            "{told}"
        );
        assert!(told.ends_with("\nwrong\nPassphrase: "), "{told}");
        assert!(
            started.elapsed() < bound,
            "ended by QEMU's end, not the bound"
        );
    }

    /// State transitions of a point of a boot: its stamped line, said while
    /// the wait waits, wakes it, and the point is the line's stamp; a point
    /// never said is unreached at QEMU's end, with what was said.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_point_of_a_boot_is_reached_as_its_line_is_said() {
        const SERVED: &str = "[    7.500000] env[1]: serving wayland-1\n";
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let booting = format!("{}[    1.000000] booting\n", kernel_started("enabled"));
        let mut machine = running_having_said(temporary.path(), &booting);
        let writer = said_while_waited(&machine.serial, &[SERVED]);
        // The point is the stamp of the line said, as the kit reads a stamp.
        let stamp = crate::timed::kernel_time(SERVED).expect("a stamped line");
        assert_eq!(
            crate::timed::reached(&machine, "serving wayland-1", crate::timeout::Timeout::Boot),
            Ok(stamp)
        );
        writer.join().expect("the writer ended");
        // QEMU's stand-in ended: the wait ends at its last look, long before
        // the category's bound, unreached, with all that was said -- as the
        // machine watched, not driven, waits for it too.
        stopped(&mut machine.guest);
        let started = Instant::now();
        let unreached = machine
            .watched()
            .reached("never said", crate::timeout::Timeout::Boot)
            .expect_err("never said");
        assert!(started.elapsed() < crate::timeout::Timeout::Boot.duration());
        assert_eq!(unreached.marker, "never said");
        assert_eq!(unreached.said, plain(&format!("{booting}{SERVED}")));
    }

    /// State transitions of a line told the daemon: the round it writes in
    /// its transcript after the line wakes the wait, which answers with that
    /// round; a line nothing answers fails at its bound, saying what was told
    /// and what the daemon said since.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_round_said_after_its_line_is_the_line_s_answer_and_none_fails_at_the_bound() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = running_having_said(temporary.path(), "booting\n");
        let (ours, daemon) = std::os::unix::net::UnixStream::pair().expect("a line");
        machine.asked = Some(ours);
        let transcript = machine.transcript.file.clone();
        let answering = std::thread::spawn(move || {
            let mut heard = String::new();
            std::io::BufReader::new(&daemon)
                .read_line(&mut heard)
                .expect("the line told");
            transcribed(&transcript, "TESTD round 2\nTESTD summary 2\n");
            (heard, daemon)
        });
        let answer = machine.ask_again(crate::timeout::Timeout::Boot.duration());
        assert_eq!(answer, "TESTD round 2\nTESTD summary 2\n");
        let (heard, _daemon) = answering.join().expect("the daemon's side");
        assert_eq!(heard, "ask\n");
        let message = failed_saying(|| machine.ask_again(Duration::ZERO));
        assert!(
            message.starts_with("no answer to \"ask\" within 0ns of asking"),
            "{message}"
        );
    }
}
