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

use std::io::{IsTerminal as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd};

use atomos_secret::SecretBox;
use atomos_syscall_process::Errno;
use atomos_syscall_process::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};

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
pub fn secret(what: &str) -> Result<SecretBox<str>, Error> {
    secret_from(what, std::io::stdin().as_fd())
}

/// [`secret`], asked of `input`.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-tui is the one crate that asks a person, on the terminal (CONTRIBUTING.md §6b)"
)]
fn secret_from(what: &str, input: BorrowedFd<'_>) -> Result<SecretBox<str>, Error> {
    let quiet = if input.is_terminal() {
        prompt(&format!("{what}: "))?;
        Some(silence(input)?)
    } else {
        None
    };
    let read = a_line(what, input);
    if let Some(quiet) = &quiet {
        restore(input, quiet);
        // The line the person ended with Enter, which the echo did not show.
        let _ = writeln!(std::io::stderr());
    }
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
    confirm_from(question, word, std::io::stdin().as_fd())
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
pub fn answer(what: &str, question: &str, words: &[&str]) -> Result<String, Error> {
    answer_from(what, question, words, std::io::stdin().as_fd())
}

/// [`answer`], asked of `input`.
fn answer_from(
    what: &str,
    question: &str,
    words: &[&str],
    input: BorrowedFd<'_>,
) -> Result<String, Error> {
    prompt(&format!("{question} Answer {}: ", words.join(" or ")))?;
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

/// A prompt on the terminal, the cursor left after it.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-tui is the one crate that asks a person, on the terminal (CONTRIBUTING.md §6b)"
)]
fn prompt(text: &str) -> Result<(), Error> {
    let mut terminal = std::io::stderr();
    terminal
        .write_all(text.as_bytes())
        .and_then(|()| terminal.flush())
        .map_err(|source| Error::Terminal {
            what: "writing the question".to_owned(),
            source,
        })
}

/// One line of `input` as text, without what ended it: read from its
/// descriptor a byte at a time, into a buffer wiped when it goes.
fn a_line(what: &str, input: BorrowedFd<'_>) -> Result<SecretBox<str>, Error> {
    // Made once at its bound, so that it never grows and leaves a copy.
    let mut kept = SecretBox::new(Box::new(Vec::with_capacity(LONGEST)));
    let line = kept.expose_secret_mut();
    let mut kept_byte = SecretBox::new(Box::new([0u8; 1]));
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
    let text = std::str::from_utf8(line).map_err(|_| Error::NotText(what.to_owned()))?;
    Ok(SecretBox::from(one_line(text)))
}

/// A line as it was meant, without what ended it: a newline, or the carriage
/// return and newline a script written elsewhere ends one with.
fn one_line(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

/// Turn the terminal's echo off, and answer how it was.
fn silence(terminal: BorrowedFd<'_>) -> Result<Termios, Error> {
    let set = |what: &str, source: Errno| Error::Terminal {
        what: what.to_owned(),
        source: source.into(),
    };
    let was =
        tcgetattr(terminal).map_err(|error| set("asking the terminal how it is set", error))?;
    let quiet = was.with_local_modes(was.local_modes() - LocalModes::ECHO);
    tcsetattr(terminal, OptionalActions::Flush, &quiet)
        .map_err(|error| set("turning the echo off", error))?;
    Ok(was)
}

/// Put the terminal back, whatever happened.
fn restore(terminal: BorrowedFd<'_>, was: &Termios) {
    let _ = tcsetattr(terminal, OptionalActions::Flush, was);
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;

    use super::{Error, answer_from, one_line, secret_from};

    /// What [`secret_from`] reads of `written`, sent down a pipe -- no
    /// terminal, so no echo to turn off -- by a writer of its own, as a
    /// pipe holds only so much.
    fn read_of(written: Vec<u8>) -> Result<String, Error> {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let sending = std::thread::spawn(move || {
            let _ = writer.write_all(&written);
        });
        let read = secret_from("the passphrase", reader.as_fd());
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
        answer_from(
            "the consent",
            "Take it?",
            &["true", "false"],
            reader.as_fd(),
        )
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
