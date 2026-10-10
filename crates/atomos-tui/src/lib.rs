// SPDX-License-Identifier: Apache-2.0

//! Everything atomos asks a person (CONTRIBUTING §6b).
//!
//! One crate for every question -- a passphrase, a confirmation before a disk
//! is overwritten, and the installer's screens when they come -- so that the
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
#![warn(missing_docs)]

use std::io::{IsTerminal as _, Write as _};

use secrecy::SecretBox;
use zeroize::Zeroizing;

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
    #[error("{what}: {source}")]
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
    let input = std::io::stdin();
    let quiet = if input.is_terminal() {
        prompt(&format!("{what}: "))?;
        Some(silence(&input)?)
    } else {
        None
    };
    let read = a_line(what);
    if let Some(quiet) = &quiet {
        restore(&input, quiet);
        // The line the person ended with Enter, which the echo did not show.
        let _ = writeln!(std::io::stderr());
    }
    let line = read?;
    let text = std::str::from_utf8(&line).map_err(|_| Error::NotText(what.to_owned()))?;
    Ok(SecretBox::new(Box::from(one_line(text))))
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
    prompt(&format!("{question} Type {word} to go on: "))?;
    let line = a_line(question)?;
    let typed = std::str::from_utf8(&line).map_err(|_| Error::NotText(question.to_owned()))?;
    Ok(one_line(typed).trim() == word)
}

/// A prompt on the terminal, the cursor left after it.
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

/// One line of standard input, read from its descriptor a byte at a time,
/// into a buffer wiped when it goes.
fn a_line(what: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut line = Zeroizing::new(Vec::with_capacity(LONGEST));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        match rustix::io::read(rustix::stdio::stdin(), &mut *byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if line.len() == LONGEST => {
                return Err(Error::TooLong {
                    what: what.to_owned(),
                });
            }
            Ok(_) => line.push(byte[0]),
            Err(rustix::io::Errno::INTR) => {}
            Err(error) => {
                return Err(Error::Terminal {
                    what: format!("reading {what}"),
                    source: error.into(),
                });
            }
        }
    }
    Ok(line)
}

/// A line as it was meant, without what ended it: a newline, or the carriage
/// return and newline a script written elsewhere ends one with.
fn one_line(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

/// Turn the terminal's echo off, and answer how it was.
fn silence(terminal: &std::io::Stdin) -> Result<rustix::termios::Termios, Error> {
    let set = |what: &str, source: rustix::io::Errno| Error::Terminal {
        what: what.to_owned(),
        source: source.into(),
    };
    let was = rustix::termios::tcgetattr(terminal)
        .map_err(|error| set("asking the terminal how it is set", error))?;
    let mut quiet = was.clone();
    quiet.local_modes -= rustix::termios::LocalModes::ECHO;
    rustix::termios::tcsetattr(terminal, rustix::termios::OptionalActions::Flush, &quiet)
        .map_err(|error| set("turning the echo off", error))?;
    Ok(was)
}

/// Put the terminal back, whatever happened.
fn restore(terminal: &std::io::Stdin, was: &rustix::termios::Termios) {
    let _ = rustix::termios::tcsetattr(terminal, rustix::termios::OptionalActions::Flush, was);
}

#[cfg(test)]
mod tests {
    use super::{Error, one_line};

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
