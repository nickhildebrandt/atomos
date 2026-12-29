// SPDX-License-Identifier: Apache-2.0

//! Everything atomos asks a person (CONTRIBUTING §6b).
//!
//! One crate for every question -- a passphrase, a confirmation before a disk
//! is overwritten, one of a few words, and the installer's screens when
//! they come -- so that the
//! look, the keys and the care taken cannot drift apart between two tools.
//! `atomos-output` shows what a command does;
//! this is the half that waits for an answer.
//!
//! A question is asked on the terminal and nowhere else: on standard error,
//! so that what a command answers on standard output is never mixed with what
//! it asked. Whether a command may ask at all is the command's to decide
//! before its first step (`--yes`); what is here asks when told to.
//!
//! ## A secret
//!
//! Typed with the terminal's echo off, and read a byte at a time into a buffer
//! of one size from the start, wiped when it goes -- not through the standard
//! library's `stdin`, which keeps a buffer of its own for as long as the
//! program runs, and whose last contents would be the passphrase. Where there
//! is no terminal it is a line of standard input, which is how a script gives
//! one: never an argument, which every account on the machine can read in the
//! process list.

#![forbid(unsafe_code)]

use std::io::{IsTerminal as _, Write};
use std::os::fd::{AsFd, BorrowedFd};

use atomos_secret::{Buffer, SecretBox};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall_process::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};

/// Why a question got no answer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Asked with nobody there to answer.
    #[error(
        "{0} has to be confirmed by a person, and there is no terminal to ask one on: --yes \
         confirms it in advance"
    )]
    Unattended(String),

    /// The terminal or standard input could not be read or set.
    #[error("{what}")]
    Terminal {
        /// What was being done.
        what: String,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },

    /// What was typed is not text.
    #[error("{0} is not UTF-8 text")]
    NotText(String),

    /// What was answered is none of the words the question takes. The
    /// answer itself is not said: it may have been a line meant for the
    /// next question, a passphrase.
    #[error("{what} was answered with none of {}", .words.join(", "))]
    NoneOf {
        /// What was asked.
        what: String,
        /// The words it takes.
        words: Vec<String>,
    },

    /// A line longer than any answer here.
    #[error("{what} is longer than {LONGEST} bytes, which no passphrase or secret here is")]
    TooLong {
        /// What was asked for.
        what: String,
    },
}

/// The longest line an answer is.
const LONGEST: usize = 64 * 1024;

/// Whether a person is there to ask: standard input and standard error are
/// both a terminal.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-tui is the one crate that asks a person, on the terminal (CONTRIBUTING.md §6b)"
)]
pub fn attended() -> bool {
    attended_on(std::io::stdin().as_fd(), std::io::stderr().as_fd())
}

/// [`attended`], of what is read from, `input`, and what a question is said
/// on, `terminal`.
fn attended_on(input: BorrowedFd<'_>, terminal: BorrowedFd<'_>) -> bool {
    input.is_terminal() && terminal.is_terminal()
}

/// Ask for something nobody should see being typed: from the terminal with
/// the echo off where there is one, and as a line of standard input where
/// there is not.
///
/// # Errors
///
/// [`Error`]: the terminal could not be set or read, or the answer is not
/// one line of text.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-tui is the one crate that asks a person, on the terminal (CONTRIBUTING.md §6b)"
)]
pub fn secret(what: &str) -> Result<SecretBox<str>, Error> {
    secret_from(what, std::io::stdin().as_fd(), &mut std::io::stderr())
}

/// [`secret`], asked of `input`, the question said on `terminal`.
///
/// A terminal is what has a terminal's settings: its echo is turned off
/// before the question is said, so that nothing typed once it shows is
/// shown, or lost to the settings' change; and put back as it was once the
/// line is read, whatever happened.
fn secret_from(
    what: &str,
    input: BorrowedFd<'_>,
    terminal: &mut impl Write,
) -> Result<SecretBox<str>, Error> {
    let Ok(was) = tcgetattr(input) else {
        return a_line(what, input);
    };
    let quiet = was.with_local_modes(was.local_modes() - LocalModes::ECHO);
    tcsetattr(input, OptionalActions::Flush, &quiet).map_err(|source| Error::Terminal {
        what: "turning the echo off".to_owned(),
        source: source.into(),
    })?;
    let read = prompt(terminal, &format!("{what}: ")).and_then(|()| a_line(what, input));
    let _ = tcsetattr(input, OptionalActions::Flush, &was);
    // The line the person ended with Enter, which the echo did not show.
    let _ = writeln!(terminal);
    read
}

/// Ask a person to confirm an act by typing a word: `yes`, in full. Anything
/// else -- `y`, Enter, the end of input -- is no.
///
/// # Errors
///
/// [`Error::Unattended`] where there is no terminal to ask on: a confirmation
/// nobody gave is not one a command may assume. And [`Error`] when the
/// terminal cannot be read.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-tui is the one crate that asks a person, on the terminal (CONTRIBUTING.md §6b)"
)]
pub fn confirm(question: &str, word: &str) -> Result<bool, Error> {
    let input = std::io::stdin();
    confirm_on(question, word, input.as_fd(), &mut std::io::stderr())
}

/// [`confirm`], asked of `input`, the question said on `terminal`: both a
/// terminal, or nobody is there to ask.
fn confirm_on(
    question: &str,
    word: &str,
    input: BorrowedFd<'_>,
    terminal: &mut (impl Write + AsFd),
) -> Result<bool, Error> {
    if !attended_on(input, terminal.as_fd()) {
        return Err(Error::Unattended(question.to_owned()));
    }
    confirm_from(question, word, input, terminal)
}

/// [`confirm`], answered by the line read from `input` -- the terminal's,
/// for [`confirm`] -- whoever is there, the question said on `terminal`:
/// the word typed in full is yes, and anything else -- another word, an
/// empty line, the end of input -- is no.
///
/// # Errors
///
/// [`Error`] where the question cannot be said, `input` cannot be read, or
/// what it holds is no text.
pub fn confirm_from(
    question: &str,
    word: &str,
    input: BorrowedFd<'_>,
    terminal: &mut impl Write,
) -> Result<bool, Error> {
    prompt(terminal, &format!("{question} Type {word} to go on: "))?;
    let typed = a_line(question, input)?;
    Ok(typed.expose_secret().trim() == word)
}

/// Ask a question one of `words` answers -- `true` or `false`, say -- and
/// answer which: on the terminal where there is one, and as a line of
/// standard input where there is not, which is how a script answers. The
/// question is said on standard error either way, so that a log shows what
/// the line answered.
///
/// # Errors
///
/// [`Error::NoneOf`] for an answer that is none of `words`, and [`Error`]
/// where the answer cannot be read.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-tui is the one crate that asks a person, on the terminal (CONTRIBUTING.md §6b)"
)]
pub fn answer(what: &str, question: &str, words: &[&str]) -> Result<String, Error> {
    answer_from(
        what,
        question,
        words,
        std::io::stdin().as_fd(),
        &mut std::io::stderr(),
    )
}

/// [`answer`], asked of `input`, the question said on `terminal`.
fn answer_from(
    what: &str,
    question: &str,
    words: &[&str],
    input: BorrowedFd<'_>,
    terminal: &mut impl Write,
) -> Result<String, Error> {
    prompt(
        terminal,
        &format!("{question} Answer {}: ", words.join(" or ")),
    )?;
    let typed = a_line(what, input)?;
    let typed = typed.expose_secret().trim();
    words
        .iter()
        .find(|word| **word == typed)
        .map(|word| (*word).to_owned())
        .ok_or_else(|| Error::NoneOf {
            what: what.to_owned(),
            words: words.iter().map(|word| (*word).to_owned()).collect(),
        })
}

/// A prompt on `terminal`, the cursor left after it.
fn prompt(terminal: &mut impl Write, text: &str) -> Result<(), Error> {
    terminal
        .write_all(text.as_bytes())
        .and_then(|()| terminal.flush())
        .map_err(|source| Error::Terminal {
            what: "writing the question".to_owned(),
            source,
        })
}

/// One line of `input` as text, without what ended it: read from its
/// descriptor a byte at a time, into secret memory wiped when it goes.
fn a_line(what: &str, input: BorrowedFd<'_>) -> Result<SecretBox<str>, Error> {
    // Made once at its bound, so that it never grows.
    let mut line = Buffer::with_capacity(LONGEST);
    let mut kept_byte = SecretBox::<[u8; 1]>::default();
    let byte = kept_byte.expose_secret_mut();
    loop {
        let read =
            retry_on_intr(|| atomos_syscall::io::read(input, &mut byte[..])).map_err(|error| {
                Error::Terminal {
                    what: format!("reading {what}"),
                    source: error.into(),
                }
            })?;
        match read {
            0 => break,
            _ if byte[0] == b'\n' => break,
            _ if line.len() == LONGEST => {
                return Err(Error::TooLong {
                    what: what.to_owned(),
                });
            }
            _ => line.push(byte[0]),
        }
    }
    let text =
        std::str::from_utf8(line.expose_secret()).map_err(|_| Error::NotText(what.to_owned()))?;
    Ok(SecretBox::from(one_line(text)))
}

/// A line as it was meant, without what ended it: a newline, or the carriage
/// return and newline a script written elsewhere ends one with.
fn one_line(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsFd as _, BorrowedFd};

    use atomos_syscall_process::termios::{LocalModes, tcgetattr};

    use super::{Error, answer_from, confirm_on, one_line, secret_from};

    /// What [`secret_from`] reads of `written`, sent down a pipe -- no
    /// terminal, so no echo to turn off -- by a writer of its own, as a
    /// pipe holds only so much.
    fn read_of(written: Vec<u8>) -> Result<String, Error> {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let sending = std::thread::spawn(move || {
            let _ = writer.write_all(&written);
        });
        let read = secret_from("the passphrase", reader.as_fd(), &mut Vec::new());
        drop(reader);
        sending.join().expect("sent");
        read.map(|secret| secret.expose_secret().to_owned())
    }

    #[test]
    fn a_secret_from_no_terminal_is_its_first_line_as_it_was_meant() {
        assert_eq!(
            read_of(b"correct horse\r\nnext".to_vec()).ok().as_deref(),
            Some("correct horse")
        );
        // The end of input ends it as a newline would.
        assert_eq!(
            read_of(b"battery".to_vec()).ok().as_deref(),
            Some("battery")
        );
        assert!(matches!(
            read_of(vec![0xff, 0xfe, b'\n']),
            Err(Error::NotText(what)) if what == "the passphrase"
        ));
        assert!(matches!(
            read_of(vec![b'x'; super::LONGEST + 1]),
            Err(Error::TooLong { .. })
        ));
    }

    /// What [`answer_from`] answers of `written`, sent down a pipe.
    fn answered(written: &[u8]) -> Result<String, Error> {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(written).expect("written");
        drop(writer);
        let mut said = Vec::new();
        let answered = answer_from(
            "the consent",
            "Take it?",
            &["true", "false"],
            reader.as_fd(),
            &mut said,
        );
        assert_eq!(
            said, b"Take it? Answer true or false: ",
            "the question, said"
        );
        answered
    }

    #[test]
    fn an_answer_is_one_of_the_words_and_nothing_else() {
        assert_eq!(answered(b"true\n").ok().as_deref(), Some("true"));
        assert_eq!(answered(b"  false \r\nmore").ok().as_deref(), Some("false"));
        let none = answered(b"a passphrase\n").expect_err("none of the words");
        assert!(matches!(&none, Error::NoneOf { what, .. } if what == "the consent"));
        assert_eq!(
            none.to_string(),
            "the consent was answered with none of true, false",
            "what was typed is not said: it may be a secret"
        );
        assert!(matches!(
            answered(b"").expect_err("nothing"),
            Error::NoneOf { .. }
        ));
        assert!(matches!(
            answered(&[0xff, b'\n']),
            Err(Error::NotText(what)) if what == "the consent"
        ));
    }

    /// A pseudo-terminal: its controlling side, where a test types, and the
    /// side a program reads as its terminal.
    fn a_terminal() -> (File, File) {
        let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
        let side = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(terminal.path())
            .expect("the terminal side");
        (File::from(terminal.controller), side)
    }

    /// Whether `terminal` shows what is typed.
    fn echoing(terminal: BorrowedFd<'_>) -> bool {
        tcgetattr(terminal)
            .expect("a terminal's settings")
            .local_modes()
            .contains(LocalModes::ECHO)
    }

    /// Where a question is said, by a person who types `line` on the
    /// controlling side once it shows, and notes whether the terminal
    /// showed what they typed.
    struct Person<'a> {
        controller: File,
        side: BorrowedFd<'a>,
        line: &'static [u8],
        echoed: Option<bool>,
        said: Vec<u8>,
    }

    impl Write for Person<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.echoed.is_none() {
                self.echoed = Some(echoing(self.side));
                self.controller.write_all(self.line)?;
            }
            self.said.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A terminal that takes nothing said on it.
    struct Refusing;

    impl Write for Refusing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Which part of the job
    /// [`a_background_asker_of_an_orphaned_group_is_refused_the_echo_off`]
    /// makes this run of the test binary plays: `leader`, `between` or
    /// `asker`.
    const PART: &str = "ATOMOS_TUI_TEST_PART";

    /// The terminal side of that test's pseudo-terminal, for each part.
    const TERMINAL: &str = "ATOMOS_TUI_TEST_TERMINAL";

    /// The part between's process ID, for the asker it starts.
    const BETWEEN: &str = "ATOMOS_TUI_TEST_BETWEEN";

    /// That test's full name, which each part runs again alone.
    const ORPHANED: &str = "tests::a_background_asker_of_an_orphaned_group_is_refused_the_echo_off";

    /// This test binary, to play `part` of the job on `terminal`.
    fn again(part: &str, terminal: &std::ffi::OsStr) -> atomos_testkit::run::Command {
        let mut command =
            atomos_testkit::run::command(std::env::current_exe().expect("the test binary"));
        command
            .args(["--exact", ORPHANED, "--test-threads=1", "--nocapture"])
            .env(PART, part)
            .env(TERMINAL, terminal);
        command
    }

    /// The job's leader: a session of its own, the terminal its
    /// controlling one and its group the terminal's foreground, and in a
    /// group of its own the part between it and the asker -- what the asker
    /// said, read to its end and said again.
    fn leading(terminal: &std::ffi::OsStr) {
        use std::io::Read as _;
        atomos_syscall::process::setsid().expect("a session of its own");
        // The controlling terminal: the first a session's leader opens.
        let _controlling = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(terminal)
            .expect("the terminal side");
        let (mut reader, writer) = std::io::pipe().expect("a pipe");
        let mut between = again("between", terminal);
        between.stdout(writer).process_group(0);
        let mut started = between.spawn().expect("the part between started");
        drop(between);
        atomos_testkit::run::reaped(&mut started, atomos_testkit::timeout::Timeout::Answer)
            .expect("the part between ended");
        let mut said = String::new();
        reader.read_to_string(&mut said).expect("the asker's word");
        print!("{said}");
    }

    /// The part between: the asker started in its group, and left -- its
    /// group then orphaned, no member's parent in the session outside it.
    fn between(terminal: &std::ffi::OsStr) -> std::process::Child {
        again("asker", terminal)
            .env(BETWEEN, std::process::id().to_string())
            .spawn()
            .expect("the asker started")
    }

    /// The asker: once the part between has ended and its group is
    /// orphaned, a secret asked on the terminal, a process of the
    /// background -- what came of it said.
    fn asking(terminal: &std::ffi::OsStr) {
        use atomos_syscall::process::{PidfdFlags, pidfd_ended_by, pidfd_open};
        use atomos_syscall_process::Errno;
        use atomos_syscall_process::process::Pid;
        // The part between by the number it said, never by this process's
        // parent: once it has ended, that is whoever took this one up.
        let between = std::env::var(BETWEEN)
            .ok()
            .and_then(|number| number.parse().ok())
            .and_then(Pid::from_raw)
            .expect("the part between");
        match pidfd_open(between, PidfdFlags::empty()) {
            // Ended already, this one taken up before: no process by the
            // number (`ESRCH`), or a number whose process has gone
            // (`EINVAL`, which pidfd_open(2) answers a number with no
            // process leading a thread group by it).
            Err(Errno::SRCH | Errno::INVAL) => {}
            opened => {
                let parent = opened.expect("its pidfd");
                let ended = pidfd_ended_by(
                    &parent,
                    std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration(),
                );
                assert_eq!(ended, Ok(true), "the part between ended");
            }
        }
        let side = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(terminal)
            .expect("the terminal side");
        match secret_from("the passphrase", side.as_fd(), &mut Vec::new()) {
            Err(Error::Terminal { what, source }) => {
                println!("refused: {what}: {:?}", source.raw_os_error());
            }
            Err(other) => println!("refused otherwise: {other:?}"),
            Ok(_) => println!("read"),
        }
    }

    #[test]
    fn a_background_asker_of_an_orphaned_group_is_refused_the_echo_off() {
        // Requirement: a terminal whose echo cannot be turned off is said,
        // and nothing is read (§6b, decision 0028). Technique: fault
        // injection by the kernel's own rule -- a process of an orphaned
        // background group reads its terminal's settings but may not set
        // them (`EIO`, termios(3) and the kernel's job control), the job
        // made of this test binary run again. Oracle: the refusal the
        // asker said, `EIO`.
        if let Some(terminal) = std::env::var_os(TERMINAL) {
            match std::env::var(PART).as_deref() {
                Ok("leader") => leading(&terminal),
                Ok("between") => drop(between(&terminal)),
                Ok("asker") => asking(&terminal),
                other => panic!("no part {other:?}"),
            }
            return;
        }
        let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
        // Started, not run to its end: a run to its end leads a group of
        // its own, and a group's leader cannot lead a session too.
        let mut leader = again("leader", terminal.path().as_os_str());
        leader.stdout(std::process::Stdio::piped());
        let started = leader.spawn().expect("the job's leader started");
        let output =
            atomos_testkit::run::finished(started, atomos_testkit::timeout::Timeout::Answer)
                .expect("the job ran");
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            said.contains(&format!("refused: turning the echo off: Some({EIO})")),
            "{said}"
        );
        drop(terminal);
    }

    /// `EIO`, the kernel's answer to a process of an orphaned background
    /// group that sets its terminal.
    const EIO: i32 = 5;

    #[test]
    fn a_secret_on_a_terminal_is_typed_unseen_and_the_terminal_put_back() {
        // What the module docs say ("A secret"): typed with the echo off,
        // the terminal as it was afterwards, whatever happened. State
        // transition over the terminal's echo: on, off while the question
        // shows, on again -- once with a line typed, once with a question
        // that could not be said. Oracle: the terminal's own settings, read
        // back from the kernel.
        let (controller, side) = a_terminal();
        assert!(echoing(side.as_fd()), "a terminal echoes to begin with");
        let mut person = Person {
            controller,
            side: side.as_fd(),
            line: b"correct horse\n",
            echoed: None,
            said: Vec::new(),
        };
        let read = secret_from("the passphrase", side.as_fd(), &mut person)
            .map(|secret| secret.expose_secret().to_owned());
        assert_eq!(read.ok().as_deref(), Some("correct horse"));
        assert_eq!(person.echoed, Some(false), "typed with the echo off");
        assert_eq!(
            person.said, b"the passphrase: \n",
            "the question, and the line Enter ended"
        );
        assert!(echoing(side.as_fd()), "the echo is back");

        let refused = secret_from("the passphrase", side.as_fd(), &mut Refusing);
        assert!(matches!(
            refused,
            Err(Error::Terminal { what, .. }) if what == "writing the question"
        ));
        assert!(
            echoing(side.as_fd()),
            "the echo is back after a failure too"
        );
    }

    #[test]
    fn a_secret_that_cannot_be_read_says_what_was_being_read() {
        // Partition: a descriptor that is no terminal and cannot be read
        // (a pipe's writing end). Oracle: the error names what was asked.
        let (_reader, writer) = std::io::pipe().expect("a pipe");
        let unread = secret_from("the passphrase", writer.as_fd(), &mut Vec::new());
        assert!(matches!(
            &unread,
            Err(Error::Terminal { what, .. }) if what == "reading the passphrase"
        ));
        assert_eq!(
            unread.map(|_| ()).expect_err("unread").to_string(),
            "reading the passphrase"
        );
    }

    #[test]
    fn a_confirmation_is_the_word_typed_in_full_where_a_person_is_there() {
        // What `confirm` says: `yes` in full is yes, anything else no,
        // and nobody to ask is a refusal. Partition: both ends a terminal,
        // with the word and without it; the answer read from no terminal;
        // the question said on none. Oracle: the function's contract.
        let (mut controller, side) = a_terminal();
        let mut terminal = side.try_clone().expect("the side again");
        let question = "Write over /dev/sdb?";
        controller.write_all(b"yes\ny\n").expect("typed");
        assert_eq!(
            confirm_on(question, "yes", side.as_fd(), &mut terminal).ok(),
            Some(true)
        );
        assert_eq!(
            confirm_on(question, "yes", side.as_fd(), &mut terminal).ok(),
            Some(false),
            "y is not yes"
        );
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        assert!(matches!(
            confirm_on(question, "yes", reader.as_fd(), &mut terminal),
            Err(Error::Unattended(asked)) if asked == question
        ));
        assert!(matches!(
            confirm_on(question, "yes", side.as_fd(), &mut writer),
            Err(Error::Unattended(asked)) if asked == question
        ));
    }

    #[test]
    fn a_line_ends_however_a_script_ended_it() {
        assert_eq!(one_line("phrase"), "phrase");
        assert_eq!(one_line("phrase\n"), "phrase");
        assert_eq!(one_line("phrase\r\n"), "phrase");
        assert_eq!(one_line("phrase\r"), "phrase");
    }

    #[test]
    fn every_refusal_says_what_was_asked() {
        let unattended = Error::Unattended("writing over /dev/sdb".to_owned()).to_string();
        assert!(unattended.starts_with("writing over /dev/sdb has to be confirmed"));
        assert!(unattended.contains("--yes"));
        assert_eq!(
            Error::NotText("the passphrase".to_owned()).to_string(),
            "the passphrase is not UTF-8 text"
        );
        assert!(
            Error::TooLong {
                what: "the secret".to_owned()
            }
            .to_string()
            .starts_with("the secret is longer than 65536 bytes")
        );
    }
}
