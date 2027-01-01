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
use std::os::fd::{AsFd as _, BorrowedFd};
use std::time::Duration;

use atomos_secret::{Buffer, SecretBox};
use atomos_syscall_process::Errno;
use atomos_syscall_process::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};

atomos_error::error! {
    /// Why a question got no answer.
    #[derive(Debug)]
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

        /// Nobody answered within the time the question waits.
        #[error("{what} was not answered within {}", minutes(*within))]
        Unanswered {
            /// What was asked.
            what: String,
            /// How long it waited.
            within: Duration,
        },

        /// A line longer than any answer here.
        #[error("{what} is longer than {LONGEST} bytes, which no passphrase or secret here is")]
        TooLong {
            /// What was asked for.
            what: String,
        },
    }
}

/// The longest line an answer is.
const LONGEST: usize = 64 * 1024;

/// `within` as a person reads it: `a minute`, `30 minutes` -- a part of a
/// minute counted as one.
fn minutes(within: Duration) -> String {
    match within.as_secs().div_ceil(60).max(1) {
        1 => "a minute".to_owned(),
        many => format!("{many} minutes"),
    }
}

/// Whether a person is there to ask: standard input and standard error are
/// both a terminal.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-tui is the one crate that asks a person, on the terminal (CONTRIBUTING.md §6b)"
)]
pub fn attended() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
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

/// Ask for a new secret, offering `proposal` -- a passphrase atomos
/// generated -- as `offered` says it: shown on the terminal where a person
/// is there, and taken where they answer with an empty line; never shown
/// where no terminal is, where an empty line stays an empty answer.
///
/// # Errors
///
/// As [`secret`].
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-tui is the one crate that asks a person, on the terminal (CONTRIBUTING.md §6b)"
)]
pub fn secret_or_proposal(
    what: &str,
    offered: &str,
    proposal: &SecretBox<str>,
) -> Result<SecretBox<str>, Error> {
    let input = std::io::stdin();
    let shown = attended();
    if shown {
        // The proposal written as it is, copied into no string of its own
        // that would outlive it unwiped.
        prompt(&format!("{offered}\n\n    "))?;
        prompt(proposal.expose_secret())?;
        prompt(
            "\n\nPress Enter to take it -- typing it once more then shows it is written down \
             -- or type a passphrase of your own.\n",
        )?;
    }
    let typed = secret_from(what, input.as_fd(), &mut std::io::stderr())?;
    Ok(taken(typed, shown, proposal))
}

/// What a person answered: `proposal` where it was `shown` and the answer
/// is empty, the answer otherwise.
fn taken(typed: SecretBox<str>, shown: bool, proposal: &SecretBox<str>) -> SecretBox<str> {
    if shown && typed.expose_secret().is_empty() {
        SecretBox::new(Box::from(proposal.expose_secret()))
    } else {
        typed
    }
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
    tcsetattr(input, OptionalActions::Flush, &quiet).map_err(refused("turning the echo off"))?;
    let read = prompt_on(terminal, &format!("{what}: ")).and_then(|()| a_line(what, input));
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
pub fn confirm(question: &str, word: &str) -> Result<bool, Error> {
    if !attended() {
        return Err(Error::Unattended(question.to_owned()));
    }
    let terminal = std::io::stdin();
    // What was typed before the question was asked answers nothing.
    flushed(terminal.as_fd())?;
    confirm_from(question, word, terminal.as_fd())
}

/// [`confirm`], answered by the line read from `input` -- the terminal's,
/// for [`confirm`] -- whoever is there: the word typed in full is yes, and
/// anything else -- another word, an empty line, the end of input -- is
/// no.
///
/// # Errors
///
/// [`Error`] where `input` cannot be read, or what it holds is no text.
pub fn confirm_from(question: &str, word: &str, input: BorrowedFd<'_>) -> Result<bool, Error> {
    prompt(&format!("{question} Type {word} to go on: "))?;
    let typed = a_line(question, input)?;
    Ok(typed.expose_secret().trim() == word)
}

/// [`confirm`] where standard error is a log that a console shows: atomos
/// Setup's, the journal's stream (`journal+console`), which takes a line
/// only once it is ended -- a prompt left open would be shown only after
/// its answer. What was typed before it is thrown away; the question is
/// said as a line of its own, ended, and the word read from standard
/// input, the console's terminal, where the person types on the line after
/// it, for `within` at most: the word typed in full is yes, and anything
/// else -- another word, an empty line, the end of input -- is no, as is
/// every answer where the word is empty.
///
/// # Errors
///
/// [`Error::Unattended`] where standard input is no terminal: nobody is
/// there to confirm it. [`Error::Unanswered`] where no line was typed
/// within `within`. And [`Error`] when the terminal cannot be read.
pub fn confirm_beside_a_log(question: &str, word: &str, within: Duration) -> Result<bool, Error> {
    confirm_beside_a_log_on(question, word, within, std::io::stdin().as_fd())
}

/// [`confirm_beside_a_log`], answered on `terminal`.
fn confirm_beside_a_log_on(
    question: &str,
    word: &str,
    within: Duration,
    terminal: BorrowedFd<'_>,
) -> Result<bool, Error> {
    if !terminal.is_terminal() {
        return Err(Error::Unattended(question.to_owned()));
    }
    flushed(terminal)?;
    prompt(&format!("{question} Type {word} to go on:\n"))?;
    answered_within(question, word, within, terminal)
}

/// What was typed on `terminal` and not read yet, thrown away: the
/// terminal set as it is, its input flushed (`TCSAFLUSH`), so that a key
/// pressed before a question was asked never answers it.
fn flushed(terminal: BorrowedFd<'_>) -> Result<(), Error> {
    let now = tcgetattr(terminal).map_err(refused("asking the terminal how it is set"))?;
    tcsetattr(terminal, OptionalActions::Flush, &now)
        .map_err(refused("throwing away what was typed before the question"))
}

/// What the terminal answered while `what` was done, as [`Error::Terminal`]
/// says it.
fn refused(what: impl Into<String>) -> impl FnOnce(Errno) -> Error {
    let what = what.into();
    move |source| Error::Terminal {
        what,
        source: source.into(),
    }
}

/// Whether the line typed on `terminal` within `within` is `word`, in
/// full: a terminal hands a line over once it is ended, so that a line
/// begun and never ended is none.
fn answered_within(
    question: &str,
    word: &str,
    within: Duration,
    terminal: BorrowedFd<'_>,
) -> Result<bool, Error> {
    let mut waited = [atomos_syscall::event::PollFd::new(
        &terminal,
        atomos_syscall::event::PollFlags::IN,
    )];
    let ready = atomos_syscall::event::poll(
        &mut waited,
        Some(&atomos_syscall::time::Timespec::from(within)),
    )
    .map_err(refused(format!("waiting for {question}")))?;
    if ready == 0 {
        return Err(Error::Unanswered {
            what: question.to_owned(),
            within,
        });
    }
    let typed = a_line(question, terminal)?;
    // An empty word is none: Enter alone never confirms.
    Ok(!word.is_empty() && typed.expose_secret().trim() == word)
}

/// A prompt on the terminal, the cursor left after it.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-tui is the one crate that asks a person, on the terminal (CONTRIBUTING.md §6b)"
)]
fn prompt(text: &str) -> Result<(), Error> {
    prompt_on(&mut std::io::stderr(), text)
}

/// A prompt on `terminal`, the cursor left after it.
fn prompt_on(terminal: &mut impl Write, text: &str) -> Result<(), Error> {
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
        match atomos_syscall::io::read(input, byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if line.len() == LONGEST => {
                return Err(Error::TooLong {
                    what: what.to_owned(),
                });
            }
            Ok(_) => line.push(byte[0]),
            Err(Errno::INTR) => {}
            Err(error) => {
                return Err(Error::Terminal {
                    what: format!("reading {what}"),
                    source: error.into(),
                });
            }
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
    use std::io::Write;
    use std::os::fd::{AsFd as _, BorrowedFd};

    use atomos_secret::SecretBox;
    use atomos_syscall_process::termios::{LocalModes, tcgetattr};

    use super::{
        Error, answered_within, confirm_beside_a_log_on, confirm_from, flushed, one_line,
        secret_from, taken,
    };

    /// What [`secret_from`] reads of `written`, sent down a pipe -- no
    /// terminal, so no echo to turn off -- by a writer of its own, as a
    /// pipe holds only so much.
    fn read_of(written: Vec<u8>) -> Result<String, Error> {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let sending = std::thread::spawn(move || {
            let _ = writer.write_all(&written);
        });
        let mut said = Vec::new();
        let read = secret_from("the passphrase", reader.as_fd(), &mut said);
        drop(reader);
        sending.join().expect("sent");
        assert!(said.is_empty(), "no question where there is no terminal");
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

    /// What [`confirm_from`] answers of `written`, sent down a pipe.
    fn confirmed(written: &[u8]) -> Result<bool, Error> {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(written).expect("written");
        drop(writer);
        confirm_from("Delete the key?", "delete", reader.as_fd())
    }

    /// Requirement: a confirmation is the word typed in full and nothing
    /// else, answered as a script answers it. Technique: equivalence
    /// classes of the line. Oracle: [`confirm_from`]'s contract.
    #[test]
    fn a_confirmation_is_the_word_typed_in_full_and_nothing_else() {
        assert_eq!(confirmed(b"delete\n").ok(), Some(true));
        assert_eq!(confirmed(b"  delete \r\nmore").ok(), Some(true));
        assert_eq!(confirmed(b"del\n").ok(), Some(false));
        assert_eq!(confirmed(b"").ok(), Some(false));
        assert!(matches!(
            confirmed(&[0xff, b'\n']),
            Err(Error::NotText(what)) if what == "Delete the key?"
        ));
    }

    /// A pseudo-terminal: its controller, where a test types, and its
    /// terminal side, which is asked.
    fn pseudo_terminal() -> (std::fs::File, std::fs::File) {
        let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
        let side = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(terminal.path())
            .expect("its terminal side");
        (std::fs::File::from(terminal.controller), side)
    }

    /// Whether `terminal` shows what is typed.
    fn echoing(terminal: BorrowedFd<'_>) -> bool {
        tcgetattr(terminal)
            .expect("a terminal's settings")
            .local_modes()
            .contains(LocalModes::ECHO)
    }

    /// Where a question is said, by a person who types `line` on the
    /// controller once it shows, and notes whether the terminal showed what
    /// they typed.
    struct Person<'a> {
        controller: std::fs::File,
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
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn a_secret_on_a_terminal_is_typed_unseen_and_the_terminal_put_back() {
        // What the module docs say ("A secret"): typed with the echo off,
        // the terminal as it was afterwards, whatever happened. State
        // transition over the terminal's echo: on, off while the question
        // shows, on again -- once with a line typed, once with a question
        // that could not be said. Oracle: the terminal's own settings, read
        // back from the kernel.
        let (controller, side) = pseudo_terminal();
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
        // Nor does what follows a question reach it.
        assert!(Refusing.flush().is_err());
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
    }

    /// Waits until a line written on the controller is one the terminal
    /// side hands over: a pseudo-terminal passes what is typed on in its
    /// own time, and a test that flushes or asks before then races it.
    fn arrived(side: &std::fs::File) {
        let fd = side.as_fd();
        let mut waited = [atomos_syscall::event::PollFd::new(
            &fd,
            atomos_syscall::event::PollFlags::IN,
        )];
        let ready = atomos_syscall::event::poll(
            &mut waited,
            Some(&atomos_syscall::time::Timespec::from(
                atomos_testkit::timeout::Timeout::Answer.duration(),
            )),
        )
        .expect("waited for the line");
        assert_eq!(ready, 1, "the line typed arrived");
    }

    #[test]
    fn a_confirmation_beside_a_log_is_the_word_typed_in_full_on_a_terminal_alone() {
        // Requirement: realuse-r4-1, an erasure confirmed by the machine's
        // name typed out on the console, and nothing else confirming it.
        // Technique: partition of what is typed on a pseudo-terminal -- the
        // word, the word among spaces, another word, Enter alone, the end
        // of input -- and of what answers: no terminal at all. Oracle: the
        // word asked for.
        let within = atomos_testkit::timeout::Timeout::Answer.duration();
        for (typed, word, confirmed) in [
            (&b"box\n"[..], "box", true),
            (b"  box \n", "box", true),
            (b"bo\n", "box", false),
            (b"yes\n", "box", false),
            (b"\n", "box", false),
            // An empty word: Enter alone confirms nothing.
            (b"\n", "", false),
        ] {
            let (mut controller, side) = pseudo_terminal();
            controller.write_all(typed).expect("typed");
            assert_eq!(
                answered_within("Erase box?", word, within, side.as_fd()).expect("answered"),
                confirmed,
                "{typed:?}"
            );
        }
        let (reader, writer) = std::io::pipe().expect("a pipe");
        drop(writer);
        assert!(matches!(
            confirm_beside_a_log_on("Erase box?", "box", within, reader.as_fd()),
            Err(Error::Unattended(question)) if question == "Erase box?"
        ));
        // Asked of this test's own standard input: never a terminal under
        // the test runner.
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            assert!(matches!(
                super::confirm_beside_a_log("Erase box?", "box", within),
                Err(Error::Unattended(_))
            ));
            assert!(matches!(
                super::confirm("Erase box?", "box"),
                Err(Error::Unattended(_))
            ));
        }
    }

    #[test]
    fn a_confirmation_beside_a_log_waits_its_time_and_takes_nothing_typed_before_it() {
        // Requirement: the coordinator's ruling of 2026-12-30 on the
        // independent review of realuse-r4-1, decision 2 -- the question
        // ends unanswered after its time, nothing confirmed, and what lay
        // typed before it was asked is thrown away. Technique: example on a
        // pseudo-terminal -- the word typed before the question, then
        // nothing; a line begun and never ended; the word typed after the
        // flush. Oracle: the time given, and the word typed after it alone.
        let within = std::time::Duration::from_millis(50);
        let (mut controller, side) = pseudo_terminal();
        controller.write_all(b"box\n").expect("typed ahead");
        arrived(&side);
        flushed(side.as_fd()).expect("flushed");
        let unanswered = answered_within("Erase box?", "box", within, side.as_fd())
            .expect_err("nothing typed since");
        assert!(
            matches!(&unanswered, Error::Unanswered { what, within: waited } if what == "Erase box?" && *waited == within),
            "{unanswered:?}"
        );
        assert_eq!(
            unanswered.to_string(),
            "Erase box? was not answered within a minute"
        );
        controller.write_all(b"bo").expect("begun");
        assert!(matches!(
            answered_within("Erase box?", "box", within, side.as_fd()),
            Err(Error::Unanswered { .. })
        ));
        controller.write_all(b"x\n").expect("ended");
        arrived(&side);
        assert!(answered_within("Erase box?", "box", within, side.as_fd()).expect("answered"));
        // The whole question: flushed, asked, then answered within its time.
        controller.write_all(b"typed ahead\n").expect("typed ahead");
        arrived(&side);
        assert!(matches!(
            confirm_beside_a_log_on("Erase box?", "box", within, side.as_fd()),
            Err(Error::Unanswered { .. })
        ));
        assert_eq!(
            super::minutes(std::time::Duration::from_mins(30)),
            "30 minutes"
        );
        assert_eq!(
            super::minutes(std::time::Duration::from_secs(61)),
            "2 minutes"
        );
        // What is no terminal has nothing to throw away, and says so.
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert!(matches!(
            flushed(reader.as_fd()),
            Err(Error::Terminal { what, .. }) if what == "asking the terminal how it is set"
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

    /// Verifies: REQ-CRYPTO-152. Technique: decision table. Oracle:
    /// specification -- a proposal is taken only where it was shown and
    /// the answer is empty; an answer typed is the answer, and an empty one
    /// where nothing was shown stays empty (the passphrase rules refuse it).
    #[test]
    fn a_proposal_is_taken_by_an_empty_answer_only_where_it_was_shown() {
        let proposal = SecretBox::<str>::new(Box::from("eleven words of the list"));
        let said = |typed: &str, shown| {
            taken(SecretBox::new(Box::from(typed)), shown, &proposal)
                .expose_secret()
                .to_owned()
        };
        assert_eq!(said("", true), "eleven words of the list");
        assert_eq!(said("my own", true), "my own");
        assert_eq!(said("", false), "");
        assert_eq!(said("my own", false), "my own");
    }
}
