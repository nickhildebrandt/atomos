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
//! before its first step (`--yes`); what is here asks when told to, and
//! refuses where there is no terminal to ask on.
//!
//! ## A secret
//!
//! A secret a command reads -- a passphrase, the recovery key's words, a
//! vault's entry -- comes from one of three places, and from nowhere else
//! (CLI-026, CLI-030 of the command line's standard): typed on the terminal,
//! from the file a flag names, or from standard input, which the flag names
//! as `-` ([`Source`]). It is never read from a line of standard input
//! nobody named, and never from an argument, which every account on the
//! machine reads in the process list. Each secret is a [`Secret`] -- what it
//! is, the flag that names its file, and its source -- and [`ready`] holds,
//! before the command's first step, that each can be had: a terminal there
//! for one to be typed and nobody saying otherwise, and standard input named
//! for one of them at most.
//!
//! Typed, it is read with the terminal's echo off a byte at a time into
//! secret memory of one size from the start, wiped when it goes -- not
//! through the standard library's `stdin`, which keeps a buffer of its own
//! for as long as the program runs, and whose last contents would be the
//! passphrase. Read from a file or standard input it is read whole, into
//! secret memory whose room is wiped as it grows ([`atomos_secret::whole`]).
//!
//! ## The terminal put back, whatever comes
//!
//! While the echo is off, the signals of the terminal and of a session's end
//! -- `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGHUP`, `SIGTSTP`, `SIGTTIN` and
//! `SIGTTOU`, those OpenSSH's `readpassphrase(3)` catches -- are blocked and
//! waited for beside the terminal, on a signalfd, with no handler: one that
//! comes puts the terminal and the mask back first, then acts as it would
//! have -- ending the process, or stopping it and, once it is continued,
//! asking again; a handler the program set gets it, and then a signal that
//! asks the program to end or stop asking -- `SIGINT`, `SIGQUIT`, `SIGTERM`,
//! `SIGHUP` -- ends the prompt with [`Error::Interrupted`], as OpenSSH's
//! `readpassphrase(3)` ends its read for all but the job-control signals,
//! where a job-control one asks again -- unless the process had it ignored
//! when the prompt was taken, as a shell's `&` and `nohup` start one, when
//! it is thrown away and the question asked again. One the
//! thread blocked already is its caller's, and left pending. A prompt in a
//! job in the background first waits to be in the foreground: it writes the
//! terminal's settings as they are before it blocks `SIGTTOU`, which stops
//! it there as a shell's job control does. A signal for the process goes to
//! any of its threads that does not block it, so a process that asks a
//! secret starts its other threads with these signals blocked ([`apart`]):
//! `atomos` makes its display, whose activity indicator is a thread, so.
//!
//! Standard input named `-` that is the terminal is refused: read whole, it
//! would show what is typed.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{IsTerminal as _, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use atomos_secret::{Buffer, Bytes, SecretBox, SecretString};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::signal::{Masking, SignalSet, SignalfdFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Disposition, Signal};
use atomos_syscall_process::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};

/// Why a question got no answer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A signal the program handles -- to end, or to stop asking -- came
    /// while the question was asked: its handler had it, and the question
    /// is not asked again.
    #[error(
        "{what} was not given: {signal} came while it was asked, and the program's handler \
         took it"
    )]
    Interrupted {
        /// What was asked.
        what: String,
        /// The signal.
        signal: Signal,
    },

    /// Asked with nobody there to answer.
    #[error(
        "{0} has to be confirmed by a person, and there is no terminal to ask one on: --yes \
         confirms it in advance"
    )]
    Unattended(String),

    /// Asked a question only a person answers, with no terminal to ask it
    /// on: a word a flag gives where nobody is there.
    #[error("{0} is asked on a terminal, and there is none")]
    Unasked(String),

    /// Secrets to be typed, where they cannot be: every one lacking, named
    /// in one refusal (REQ-CLI-35).
    #[error("{0}")]
    Untyped(Lacking),

    /// Two secrets named standard input, which holds one.
    #[error(
        "{first} - and {second} - both name standard input, which gives one of them: name a file \
         for the other (a `-` once in a run)"
    )]
    StandardInputTwice {
        /// The flag that named it first.
        first: &'static str,
        /// The flag that named it again.
        second: &'static str,
    },

    /// A secret named standard input, which is the terminal: read so, what
    /// is typed would be shown.
    #[error(
        "{flag} - names standard input, which is the terminal and would show what is typed: \
         leave {flag} out to type it with the echo off, or name a file"
    )]
    StandardInputIsTheTerminal {
        /// The flag that named it.
        flag: &'static str,
    },

    /// The file a secret is in could not be read.
    #[error("reading {what} from {from}")]
    Unreadable {
        /// The secret.
        what: String,
        /// Where it was to be read from: the file, or standard input.
        from: Source,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },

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

    /// A secret of one line -- a passphrase -- given as more.
    #[error(
        "{what} from {from} is more than one line, and a passphrase is one: the file holds it, \
         and a line's end after it at the most"
    )]
    NotOneLine {
        /// The secret.
        what: String,
        /// Where it was read from.
        from: Source,
    },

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

    /// More than any answer here is.
    #[error("{what} is longer than {longest} bytes, which no such secret here is")]
    TooLong {
        /// What was asked for.
        what: String,
        /// The most it may be.
        longest: usize,
    },
}

/// Why a secret cannot be typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Untyped {
    /// `--yes` says nobody is there.
    Unattended,
    /// Standard input or standard error is no terminal.
    NoTerminal,
}

/// The secrets a command lacks, none of which can be typed: each with the
/// flag that names its file, in the order they are asked, a flag once --
/// and why (REQ-CLI-35).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lacking {
    named: Vec<(String, &'static str)>,
    why: Untyped,
}

impl Lacking {
    /// Those of `secrets` that are typed, as `why` says none can be; none
    /// where none is typed.
    fn of(secrets: &[&Secret], why: Untyped) -> Option<Self> {
        let mut lacking: Vec<(String, &'static str)> = Vec::new();
        for secret in secrets.iter().filter(|secret| secret.typed()) {
            if lacking.iter().all(|(_, flag)| *flag != secret.flag) {
                lacking.push((secret.what.clone(), secret.flag));
            }
        }
        (!lacking.is_empty()).then_some(Self {
            named: lacking,
            why,
        })
    }

    /// Why none can be typed.
    #[must_use]
    pub fn why(&self) -> Untyped {
        self.why
    }

    /// The flags that name their files, in the order they are asked.
    pub fn flags(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.named.iter().map(|(_, flag)| *flag)
    }
}

impl fmt::Display for Lacking {
    /// One secret by itself; several in one sentence, each flag named.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let [(what, flag)] = self.named.as_slice() {
            let why = match self.why {
                Untyped::Unattended => "--yes says nobody is there to type it",
                Untyped::NoTerminal => "there is no terminal to type it on",
            };
            return write!(
                formatter,
                "{what} is typed on a terminal, and {why}: name its file with {flag} <PATH>, or \
                 give {flag} - to read it from standard input"
            );
        }
        let why = match self.why {
            Untyped::Unattended => "--yes says nobody is there to type them",
            Untyped::NoTerminal => "there is no terminal to type them on",
        };
        let whats: Vec<&str> = self.named.iter().map(|(what, _)| what.as_str()).collect();
        let flags: Vec<String> = self
            .named
            .iter()
            .map(|(_, flag)| format!("{flag} <PATH>"))
            .collect();
        write!(
            formatter,
            "{} are typed on a terminal, and {why}: name their files with {}, or give one of \
             these flags - to read its secret from standard input",
            listed(&whats),
            listed(&flags)
        )
    }
}

/// `items` as a sentence lists them: `a`, `a and b`, `a, b and c`.
fn listed<S: AsRef<str>>(items: &[S]) -> String {
    match items {
        [] => String::new(),
        [only] => only.as_ref().to_owned(),
        [head @ .., last] => {
            let head: Vec<&str> = head.iter().map(AsRef::as_ref).collect();
            format!("{} and {}", head.join(", "), last.as_ref())
        }
    }
}

/// The longest line an answer is, and the longest a passphrase or the
/// recovery key's words are, read from a file.
pub const LONGEST: usize = 64 * 1024;

/// Where a secret is read from (CLI-026, CLI-030).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// Typed on the terminal, the echo off: where no flag names a file.
    Terminal,
    /// The file the flag names, read whole.
    File(PathBuf),
    /// Standard input, read to its end: the flag's `-`.
    StandardInput,
}

impl Source {
    /// The source a flag's value names: `-` standard input, any other path
    /// its file; and the terminal, where the flag is not given.
    #[must_use]
    pub fn named(value: Option<&Path>) -> Self {
        match value {
            None => Self::Terminal,
            Some(path) if path.as_os_str() == "-" => Self::StandardInput,
            Some(path) => Self::File(path.to_owned()),
        }
    }
}

impl fmt::Display for Source {
    /// Where it is, as a sentence says it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Terminal => formatter.write_str("the terminal"),
            Self::File(path) => write!(formatter, "{}", path.display()),
            Self::StandardInput => formatter.write_str("standard input"),
        }
    }
}

/// A secret a command reads: what it is, said in its question and in every
/// refusal; the flag that names its file; and where it is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    what: String,
    flag: &'static str,
    source: Source,
}

impl Secret {
    /// The secret `what`, whose file the flag `flag` names as `value`: read
    /// from the terminal where it is not given.
    #[must_use]
    pub fn new(what: impl Into<String>, flag: &'static str, value: Option<&Path>) -> Self {
        Self {
            what: what.into(),
            flag,
            source: Source::named(value),
        }
    }

    /// Another secret, `what`, asked on the terminal where this one is --
    /// the same passphrase again, to see that it was typed as meant -- under
    /// the same flag.
    #[must_use]
    pub fn again(&self, what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            flag: self.flag,
            source: Source::Terminal,
        }
    }

    /// What it is.
    #[must_use]
    pub fn what(&self) -> &str {
        &self.what
    }

    /// Where it is read from.
    #[must_use]
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// Whether a person types it.
    #[must_use]
    pub fn typed(&self) -> bool {
        self.source == Source::Terminal
    }

    /// A secret of one line, a passphrase: typed, or the file's or standard
    /// input's text -- a line's end after it is not part of it.
    ///
    /// # Errors
    ///
    /// [`Error`]: no terminal to type it on, a file that cannot be read, or
    /// what was given is no text, more than one line, or longer than
    /// [`LONGEST`].
    pub fn line(&self) -> Result<SecretString, Error> {
        if self.typed() {
            return self.typed_on(std::io::stdin().as_fd());
        }
        let text = self.text()?;
        let line = one_line(text.expose_secret());
        if line.contains('\n') {
            return Err(Error::NotOneLine {
                what: self.what.clone(),
                from: self.source.clone(),
            });
        }
        Ok(SecretString::from(line))
    }

    /// A secret of text, as it is: typed as a line, or the whole of the file
    /// or of standard input -- the recovery key's words, in the rows of the
    /// file they were written to.
    ///
    /// # Errors
    ///
    /// As [`Secret::line`], more than one line aside.
    pub fn text(&self) -> Result<SecretString, Error> {
        if self.typed() {
            return self.typed_on(std::io::stdin().as_fd());
        }
        let bytes = self.bytes(LONGEST)?;
        let text = std::str::from_utf8(bytes.expose_secret())
            .map_err(|_| Error::NotText(self.what.clone()))?;
        Ok(SecretString::from(text))
    }

    /// A secret as its bytes are, at most `longest`: typed as a line, or the
    /// whole of the file or of standard input -- a key, a certificate, a
    /// token, as somebody handed it over.
    ///
    /// # Errors
    ///
    /// As [`Secret::line`], more than one line aside.
    pub fn bytes(&self, longest: usize) -> Result<Bytes, Error> {
        // Read through no buffer of the standard library's: every byte goes
        // into the one buffer, which is wiped.
        let read = match &self.source {
            Source::Terminal => {
                return self.typed_on(std::io::stdin().as_fd()).map(Bytes::from);
            }
            Source::File(path) => std::fs::File::open(path)
                .and_then(|mut file| atomos_secret::whole(&mut file, longest)),
            Source::StandardInput => atomos_secret::standard_input()
                .and_then(|mut input| atomos_secret::whole(&mut input, longest)),
        };
        let unreadable = |source| Error::Unreadable {
            what: self.what.clone(),
            from: self.source.clone(),
            source,
        };
        read.map_err(|error| {
            if error.kind() == std::io::ErrorKind::FileTooLarge {
                Error::TooLong {
                    what: self.what.clone(),
                    longest,
                }
            } else {
                unreadable(error)
            }
        })
    }

    /// Whether it can be read where its flag names a file, checked without
    /// opening it: the file there, no directory, and this process allowed
    /// to read it (`faccessat(2)`) -- a named pipe left to the writer that
    /// waits on it, whose one secret an open would take. What a rehearsal
    /// checks in place of reading the secret (CLI-060), and a run before its
    /// first step; the terminal and standard input are [`ready`]'s to check.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] for a file that is not there, may not be read,
    /// or is a directory.
    pub fn readable(&self) -> Result<(), Error> {
        use atomos_syscall::fs::{Access, AtFlags, CWD};

        let Source::File(path) = &self.source else {
            return Ok(());
        };
        std::fs::metadata(path)
            .and_then(|found| {
                if found.is_dir() {
                    Err(std::io::ErrorKind::IsADirectory.into())
                } else {
                    atomos_syscall::fs::accessat(
                        CWD,
                        path.as_path(),
                        Access::READ_OK,
                        AtFlags::EACCESS,
                    )
                    .map_err(std::io::Error::from)
                }
            })
            .map_err(|source| Error::Unreadable {
                what: self.what.clone(),
                from: self.source.clone(),
                source,
            })
    }

    /// Typed on `terminal`, with its echo off, the question said on
    /// standard error: refused where it is none.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-tui is the one crate that asks a person, on the terminal (CONTRIBUTING.md §6b)"
    )]
    fn typed_on(&self, terminal: BorrowedFd<'_>) -> Result<SecretString, Error> {
        if !terminal.is_terminal() {
            return Err(self.untyped(Untyped::NoTerminal));
        }
        typed(&self.what, terminal, &mut std::io::stderr())
    }

    /// The refusal of a secret that cannot be typed, for `why`.
    fn untyped(&self, why: Untyped) -> Error {
        Error::Untyped(Lacking {
            named: vec![(self.what.clone(), self.flag)],
            why,
        })
    }
}

/// Before the first step: whether every one of `secrets` can be had --
/// each to be typed with a terminal there and nobody saying otherwise
/// (`unattended`, `--yes`), and standard input named for one of them at the
/// most (CLI-026).
///
/// # Errors
///
/// [`Error::Untyped`] naming every one that cannot be typed, at once
/// (REQ-CLI-35); [`Error::StandardInputIsTheTerminal`] for one that names
/// standard input where that is the terminal; and
/// [`Error::StandardInputTwice`] for a second that names standard input.
pub fn ready(secrets: &[&Secret], unattended: bool) -> Result<(), Error> {
    ready_as(
        secrets,
        unattended,
        (attended(), std::io::stdin().is_terminal()),
    )
}

/// [`ready`], `attended` saying whether a terminal is there to type on, and
/// `input_is_terminal` whether standard input is one.
fn ready_as(
    secrets: &[&Secret],
    unattended: bool,
    (attended, input_is_terminal): (bool, bool),
) -> Result<(), Error> {
    let why = if unattended {
        Some(Untyped::Unattended)
    } else if attended {
        None
    } else {
        Some(Untyped::NoTerminal)
    };
    if let Some(lacking) = why.and_then(|why| Lacking::of(secrets, why)) {
        return Err(Error::Untyped(lacking));
    }
    if let Some(piped) = secrets
        .iter()
        .find(|secret| input_is_terminal && secret.source == Source::StandardInput)
    {
        return Err(Error::StandardInputIsTheTerminal { flag: piped.flag });
    }
    standard_input_once(secrets)
}

/// Whether standard input is named for one of `secrets` at the most: a run
/// reads it for one secret, whatever it needs (CLI-026). One flag named
/// twice -- a passphrase that opens a key and is asked again -- is one.
///
/// # Errors
///
/// [`Error::StandardInputTwice`] for the second flag that names it.
pub fn standard_input_once(secrets: &[&Secret]) -> Result<(), Error> {
    let mut reading: Option<&'static str> = None;
    for secret in secrets
        .iter()
        .filter(|secret| secret.source == Source::StandardInput)
    {
        match reading {
            Some(first) if first != secret.flag => {
                return Err(Error::StandardInputTwice {
                    first,
                    second: secret.flag,
                });
            }
            _ => reading = Some(secret.flag),
        }
    }
    Ok(())
}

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

/// `make`, its threads started with the terminal's signals blocked: a
/// thread that serves the process -- a display's activity indicator -- and
/// must not take the signal a secret's prompt waits for (the crate's "The
/// terminal put back").
///
/// # Errors
///
/// What `pthread_sigmask(3)` answered, with nothing made: none, for the
/// signals named here.
pub fn apart<R>(make: impl FnOnce() -> R) -> Result<R, Error> {
    let set = terminal_signals()?;
    let before = atomos_syscall::signal::pthread_sigmask(Masking::Block, set)
        .map_err(failed("blocking the terminal's signals"))?;
    let result = make();
    atomos_syscall::signal::pthread_sigmask(Masking::Unblock, set.without(before))
        .map_err(failed("unblocking the terminal's signals"))?;
    Ok(result)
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
/// answer which, typed on the terminal. Where there is none, a flag answers
/// it, and the command names it.
///
/// # Errors
///
/// [`Error::Unasked`] where there is no terminal, [`Error::NoneOf`] for an
/// answer that is none of `words`, and [`Error`] where the answer cannot be
/// read.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-tui is the one crate that asks a person, on the terminal (CONTRIBUTING.md §6b)"
)]
pub fn answer(what: &str, question: &str, words: &[&str]) -> Result<String, Error> {
    if !attended() {
        return Err(Error::Unasked(what.to_owned()));
    }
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

/// The line the person ended -- with Enter, or a signal -- which the echo
/// did not show, ended on `terminal`.
fn line_ended(terminal: &mut impl Write) {
    let _ = writeln!(terminal);
}

/// The signals a secret's prompt waits for beside the terminal.
const TERMINAL_SIGNALS: [Signal; 7] = [
    Signal::INT,
    Signal::QUIT,
    Signal::TERM,
    Signal::HUP,
    Signal::TSTP,
    Signal::TTIN,
    Signal::TTOU,
];

/// [`TERMINAL_SIGNALS`] as a set.
fn terminal_signals() -> Result<SignalSet, Error> {
    TERMINAL_SIGNALS
        .iter()
        .try_fold(SignalSet::empty(), |set, signal| set.with(*signal))
        .map_err(failed("naming the terminal's signals"))
}

/// The refusal of a call to the terminal or the signals, saying what was
/// being done: made of the call's error, once it is refused.
fn failed(what: impl Into<String>) -> impl FnOnce(Errno) -> Error {
    move |error| Error::Terminal {
        what: what.into(),
        source: error.into(),
    }
}

/// `what`, typed on `terminal` with its echo off, the question said on
/// `said`, the terminal's signals waited for beside it: one that comes puts
/// the terminal back and acts as it would have, and where the process goes
/// on -- continued after a stop, or the signal ignored -- the question is
/// asked again. The echo is off before the question shows, so that nothing
/// typed once it shows is shown, or lost to the settings' change.
fn typed(
    what: &str,
    terminal: BorrowedFd<'_>,
    said: &mut impl Write,
) -> Result<SecretString, Error> {
    loop {
        let held = Held::taken(terminal)?;
        let asked =
            prompt(said, &format!("{what}: ")).and_then(|()| a_typed_line(what, terminal, &held));
        drop(held);
        line_ended(said);
        match asked? {
            Typed::Line(line) => return Ok(line),
            Typed::Signal(signal, disposition) => {
                acted_on(signal, disposition)?;
                if disposition == Disposition::Caught && !JOB_CONTROL.contains(&signal) {
                    return Err(Error::Interrupted {
                        what: what.to_owned(),
                        signal,
                    });
                }
            }
        }
    }
}

/// The signals of a shell's job control, after which a prompt the
/// program's handler let go on asks again: any other its handler took ends
/// the prompt.
const JOB_CONTROL: [Signal; 3] = [Signal::TSTP, Signal::TTIN, Signal::TTOU];

/// What came of a prompt.
enum Typed {
    /// The line typed.
    Line(SecretString),
    /// A signal, before the line was whole, and what it did when the prompt
    /// was taken.
    Signal(Signal, Disposition),
}

/// `signal`, which came while the echo was off and is the terminal's again,
/// acted on as it would have been, by its `disposition` when the prompt was
/// taken: raised again, unless the process ignored it -- the signalfd took
/// it in place of the action it would have had. A handler's signal goes to
/// the handler.
fn acted_on(signal: Signal, disposition: Disposition) -> Result<(), Error> {
    if disposition != Disposition::Ignored {
        let us =
            atomos_syscall::process::getpid().map_err(failed("asking the process's own ID"))?;
        // The process ends here, or stops until it is continued, or its own
        // handler runs.
        atomos_syscall_process::process::kill_process(us, signal)
            .map_err(failed("raising the signal again"))?;
    }
    Ok(())
}

/// The terminal held by a prompt: its echo off and the terminal's signals
/// blocked and read from a descriptor -- both put back as they were when it
/// goes, whatever ended the prompt.
struct Held<'a> {
    terminal: BorrowedFd<'a>,
    /// The terminal's settings before.
    was: Termios,
    /// The signals the block added to the thread's mask, which are all it
    /// takes away again, and all the prompt reads: one blocked before is
    /// the caller's.
    added: SignalSet,
    signals: OwnedFd,
    /// What each of the terminal's signals did when the prompt was taken.
    found: Vec<(Signal, Disposition)>,
}

impl<'a> Held<'a> {
    /// `terminal` held: in the foreground first -- the terminal's settings
    /// written as they are, which stops a job in the background until it is
    /// brought to the foreground, as a shell's job control has it, since a
    /// blocked `SIGTTOU` would let it through -- then the signals blocked,
    /// so that none comes between the echo turned off and the wait that
    /// hears it.
    fn taken(terminal: BorrowedFd<'a>) -> Result<Self, Error> {
        let set = terminal_signals()?;
        let found = TERMINAL_SIGNALS
            .iter()
            .map(|signal| {
                atomos_syscall_process::process::disposition(*signal)
                    .map(|disposition| (*signal, disposition))
                    .map_err(failed("asking what the signal does"))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let settings = tcgetattr(terminal).map_err(failed("asking the terminal how it is set"))?;
        tcsetattr(terminal, OptionalActions::Flush, &settings)
            .map_err(failed("taking the terminal in the foreground"))?;
        // The descriptor first, over the signals the block is to add -- the
        // mask read, unchanged -- so that nothing is to be undone where it
        // cannot be made.
        let before = atomos_syscall::signal::pthread_sigmask(Masking::Block, SignalSet::empty())
            .map_err(failed("reading the thread's signal mask"))?;
        let added = set.without(before);
        let signals = atomos_syscall::signal::signalfd(
            added,
            SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC,
        )
        .map_err(failed("waiting for the terminal's signals"))?;
        atomos_syscall::signal::pthread_sigmask(Masking::Block, added)
            .map_err(failed("blocking the terminal's signals"))?;
        // Held from here, as the terminal is: a refusal to silence it puts
        // back the settings it has and the mask.
        let mut held = Self {
            terminal,
            was: settings,
            added,
            signals,
            found,
        };
        held.was = silence(terminal)?;
        Ok(held)
    }

    /// The descriptor the terminal's signals are read from.
    fn signals(&self) -> &OwnedFd {
        &self.signals
    }

    /// What `signal` did when the prompt was taken; the default for one it
    /// does not wait for, which it never reads.
    fn disposition(&self, signal: Signal) -> Disposition {
        self.found
            .iter()
            .find(|(found, _)| *found == signal)
            .map_or(Disposition::Default, |(_, disposition)| *disposition)
    }
}

impl Drop for Held<'_> {
    /// The terminal first, then the mask: a signal let through acts on a
    /// terminal as it was.
    fn drop(&mut self) {
        restore(self.terminal, &self.was);
        let _ = atomos_syscall::signal::pthread_sigmask(Masking::Unblock, self.added);
    }
}

/// One line typed on `terminal`, read a byte at a time as it is ready, or
/// the first of the terminal's signals `held` reads before it is whole.
fn a_typed_line(what: &str, terminal: BorrowedFd<'_>, held: &Held<'_>) -> Result<Typed, Error> {
    let signals = held.signals();
    // Made once at its bound, so that it never grows.
    let mut line = Buffer::with_capacity(LONGEST);
    let mut kept_byte = SecretBox::<[u8; 1]>::default();
    let byte = kept_byte.expose_secret_mut();
    loop {
        let mut waited = [
            PollFd::new(&terminal, PollFlags::IN),
            PollFd::new(signals, PollFlags::IN),
        ];
        match atomos_syscall::event::poll(&mut waited, None) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => return Err(failed(format!("waiting for {what}"))(error)),
        }
        if waited[1].revents().contains(PollFlags::IN)
            && let Ok(signal) = atomos_syscall::signal::signalfd_read(signals)
        {
            return Ok(Typed::Signal(signal, held.disposition(signal)));
        }
        if waited[0].revents().is_empty() {
            continue;
        }
        match next_byte(what, terminal, byte, line.len())? {
            Some(b'\n') | None => break,
            Some(read) => line.push(read),
        }
    }
    let text =
        std::str::from_utf8(line.expose_secret()).map_err(|_| Error::NotText(what.to_owned()))?;
    Ok(Typed::Line(SecretString::from(one_line(text))))
}

/// The next byte of `input` into `byte`, a line of `had` bytes so far:
/// `None` at the end of input.
fn next_byte(
    what: &str,
    input: BorrowedFd<'_>,
    byte: &mut [u8; 1],
    had: usize,
) -> Result<Option<u8>, Error> {
    let read = retry_on_intr(|| atomos_syscall::io::read(input, &mut byte[..]))
        .map_err(failed(format!("reading {what}")))?;
    match read {
        0 => Ok(None),
        _ if byte[0] != b'\n' && had == LONGEST => Err(Error::TooLong {
            what: what.to_owned(),
            longest: LONGEST,
        }),
        _ => Ok(Some(byte[0])),
    }
}

/// One line of `input` as text, without what ended it: read from its
/// descriptor a byte at a time, into secret memory wiped when it goes.
fn a_line(what: &str, input: BorrowedFd<'_>) -> Result<SecretString, Error> {
    // Made once at its bound, so that it never grows.
    let mut line = Buffer::with_capacity(LONGEST);
    let mut kept_byte = SecretBox::<[u8; 1]>::default();
    let byte = kept_byte.expose_secret_mut();
    while let Some(read) = next_byte(what, input, byte, line.len())? {
        if read == b'\n' {
            break;
        }
        line.push(read);
    }
    let text =
        std::str::from_utf8(line.expose_secret()).map_err(|_| Error::NotText(what.to_owned()))?;
    Ok(SecretString::from(one_line(text)))
}

/// A line as it was meant, without what ended it: a newline, or the carriage
/// return and newline a script written elsewhere ends one with.
fn one_line(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

/// Turn the terminal's echo off, and answer how it was.
fn silence(terminal: BorrowedFd<'_>) -> Result<Termios, Error> {
    let was = tcgetattr(terminal).map_err(failed("asking the terminal how it is set"))?;
    let quiet = was.with_local_modes(was.local_modes() - LocalModes::ECHO);
    tcsetattr(terminal, OptionalActions::Flush, &quiet).map_err(failed("turning the echo off"))?;
    Ok(was)
}

/// Put the terminal back, whatever happened.
fn restore(terminal: BorrowedFd<'_>, was: &Termios) {
    let _ = tcsetattr(terminal, OptionalActions::Flush, was);
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsFd as _, BorrowedFd};
    use std::path::Path;

    use atomos_syscall_process::termios::{LocalModes, tcgetattr};

    use super::{
        Error, LONGEST, Lacking, Secret, Source, Untyped, a_line, answer_from, confirm_on,
        one_line, ready_as, typed,
    };

    /// A secret named `flag`, read from `value`.
    fn named(flag: &'static str, value: Option<&str>) -> Secret {
        Secret::new(format!("the {flag}"), flag, value.map(Path::new))
    }

    /// Why `checked` was refused as secrets that cannot be typed, and the
    /// flags it named; none where it was not.
    fn lacking(checked: Result<(), Error>) -> Option<(Untyped, Vec<&'static str>)> {
        match checked {
            Err(Error::Untyped(lacking)) => Some((lacking.why(), lacking.flags().collect())),
            _ => None,
        }
    }

    /// Verifies: CLI-026 and CLI-030 (a secret comes from a terminal, a
    /// named file or `-`, standard input once in a run). Technique:
    /// partition over {typed with a terminal, typed under `--yes`, typed
    /// with no terminal, a file, `-`, `-` twice, `-` twice under one flag,
    /// files only under `--yes`, `-` that is the terminal}. Oracle: the
    /// rules' text.
    #[test]
    fn a_secret_s_source_is_checked_before_the_first_step() {
        let typed = named("--passphrase-file", None);
        let file = named("--passphrase-file", Some("phrase"));
        let piped = named("--passphrase-file", Some("-"));
        let words = named("--recovery-key-file", Some("-"));
        let words_from_a_file = named("--recovery-key-file", Some("words"));
        assert!(ready_as(&[&typed], false, (true, true)).is_ok());
        assert_eq!(
            lacking(ready_as(&[&file, &typed], true, (true, true))),
            Some((Untyped::Unattended, vec!["--passphrase-file"]))
        );
        assert_eq!(
            lacking(ready_as(&[&typed], false, (false, false))),
            Some((Untyped::NoTerminal, vec!["--passphrase-file"]))
        );
        assert!(ready_as(&[&file], true, (false, false)).is_ok());
        assert!(ready_as(&[&piped], true, (false, false)).is_ok());
        assert!(ready_as(&[&piped, &words_from_a_file], true, (false, false)).is_ok());
        assert!(matches!(
            ready_as(&[&piped, &file, &words], true, (false, false)),
            Err(Error::StandardInputTwice {
                first: "--passphrase-file",
                second: "--recovery-key-file"
            })
        ));
        // One flag's `-`, asked twice -- a passphrase opening the key and
        // writing a new one -- is one source.
        assert!(ready_as(&[&piped, &piped], true, (false, false)).is_ok());
        assert!(ready_as(&[], true, (false, false)).is_ok());
        // `-` where standard input is the terminal: read so, it would show
        // what is typed.
        assert!(matches!(
            ready_as(&[&piped], false, (true, true)),
            Err(Error::StandardInputIsTheTerminal {
                flag: "--passphrase-file"
            })
        ));
        assert!(ready_as(&[&file], false, (true, true)).is_ok());
    }

    /// Verifies: CLI-026 -- a flag's value names a secret's source: none the
    /// terminal, `-` standard input, anything else a file, `./-` among them.
    /// Technique: equivalence partition of the value, with the boundary
    /// `./-`. Oracle: the source named, and how it is said.
    #[test]
    fn a_flag_s_value_names_its_source() {
        assert_eq!(Source::named(None), Source::Terminal);
        assert_eq!(Source::named(Some(Path::new("-"))), Source::StandardInput);
        assert_eq!(
            Source::named(Some(Path::new("./-"))),
            Source::File("./-".into())
        );
        assert_eq!(Source::Terminal.to_string(), "the terminal");
        assert_eq!(Source::StandardInput.to_string(), "standard input");
        assert_eq!(Source::File("a/b".into()).to_string(), "a/b");
        let secret = named("--passphrase-file", Some("-"));
        assert_eq!(secret.what(), "the --passphrase-file");
        assert_eq!(secret.source(), &Source::StandardInput);
        assert!(!secret.typed());
        // The same passphrase again is typed, under the same flag.
        let again = secret.again("the same passphrase again");
        assert!(again.typed());
        assert_eq!(again.what(), "the same passphrase again");
        assert_eq!(
            lacking(ready_as(&[&again], true, (true, true))),
            Some((Untyped::Unattended, vec!["--passphrase-file"]))
        );
    }

    /// Verifies: REQ-CLI-35 -- a command that cannot finish without a
    /// person refuses before its first step naming every answer it lacks,
    /// not only the first. Technique: partition over {several typed under
    /// `--yes`, several typed with no terminal, one flag asked twice, typed
    /// beside a file and `-`}, with the boundary of one lacking. Oracle: the
    /// flags named, in the order asked, a flag once, and the refusal's
    /// sentence.
    #[test]
    fn every_secret_that_cannot_be_typed_is_named_in_one_refusal() {
        let passphrase = named("--passphrase-file", None);
        let again = passphrase.again("the same passphrase again");
        let words = named("--recovery-key-file", None);
        let vault = named("--vault-passphrase-file", None);
        let entry = named("--file", None);
        let piped = named("--file", Some("-"));
        let all = [&passphrase, &again, &words, &vault, &entry];
        let flags = vec![
            "--passphrase-file",
            "--recovery-key-file",
            "--vault-passphrase-file",
            "--file",
        ];
        assert_eq!(
            lacking(ready_as(&all, true, (true, false))),
            Some((Untyped::Unattended, flags.clone()))
        );
        assert_eq!(
            lacking(ready_as(&all, false, (false, false))),
            Some((Untyped::NoTerminal, flags))
        );
        assert_eq!(
            lacking(ready_as(
                &[&piped, &words, &passphrase],
                true,
                (false, false)
            )),
            Some((
                Untyped::Unattended,
                vec!["--recovery-key-file", "--passphrase-file"]
            ))
        );
        assert_eq!(lacking(ready_as(&[&piped], true, (false, false))), None);
        let said = ready_as(&[&passphrase, &words, &entry], true, (true, true))
            .expect_err("three typed under --yes");
        assert_eq!(
            said.to_string(),
            "the --passphrase-file, the --recovery-key-file and the --file are typed on a \
             terminal, and --yes says nobody is there to type them: name their files with \
             --passphrase-file <PATH>, --recovery-key-file <PATH> and --file <PATH>, or give one \
             of these flags - to read its secret from standard input"
        );
    }

    /// A file of `content` in a directory of its own, and the secret read
    /// from it.
    fn from_a_file(content: &[u8]) -> (tempfile::TempDir, Secret) {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("secret");
        std::fs::write(&file, content).expect("written");
        let secret = Secret::new("the passphrase", "--passphrase-file", Some(&file));
        (directory, secret)
    }

    /// Verifies: CLI-030 (a passphrase from a file). Technique: boundary
    /// on its line's end -- none, a newline, a carriage return and a
    /// newline, a second line. Oracle: the file holds one line, its end
    /// not part of it.
    #[test]
    fn a_passphrase_from_a_file_is_its_one_line() {
        for (content, read) in [
            (&b"correct horse"[..], "correct horse"),
            (b"correct horse\n", "correct horse"),
            (b"correct horse\r\n", "correct horse"),
            (b"", ""),
        ] {
            let (_directory, secret) = from_a_file(content);
            assert_eq!(
                secret.line().expect("read").expose_secret(),
                read,
                "{content:?}"
            );
        }
        let (_directory, secret) = from_a_file(b"correct\nhorse\n");
        let refused = secret.line().expect_err("two lines");
        assert!(matches!(&refused, Error::NotOneLine { .. }));
        let said = atomos_error::said(&refused);
        assert!(said.contains("is more than one line"), "{said}");
        let (_directory, secret) = from_a_file(&[0xff, 0xfe]);
        assert!(matches!(secret.line(), Err(Error::NotText(what)) if what == "the passphrase"));
        let (_directory, secret) = from_a_file(&vec![b'x'; LONGEST + 1]);
        assert!(matches!(
            secret.line(),
            Err(Error::TooLong {
                longest: LONGEST,
                ..
            })
        ));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: CLI-030 (a passphrase from a file is its one line).
        /// Technique: property over any text with no line's end in it, not
        /// ending in a carriage return, and each way a script ends a line.
        /// Oracle: the text as written, read back whole.
        #[test]
        fn any_one_line_reads_back_as_written_however_it_ends(
            text in "(\\PC|\r){0,64}",
            ending in proptest::sample::select(vec!["", "\n", "\r\n"]),
        ) {
            proptest::prop_assume!(!text.ends_with('\r'));
            let (_directory, secret) = from_a_file(format!("{text}{ending}").as_bytes());
            let read = secret.line().expect("one line");
            proptest::prop_assert_eq!(read.expose_secret(), text.as_str());
        }

        /// Verifies: CLI-030 (a passphrase is one line, and no more than a
        /// secret holds). Technique: property over any two lines, the
        /// second or an end after it there, and any length past the
        /// longest. Oracle: each refused as more than one line, or as too
        /// long.
        #[test]
        fn more_than_one_line_or_than_a_secret_holds_is_refused(
            first in "\\PC{0,32}",
            second in "\\PC{0,32}",
            ending in proptest::sample::select(vec!["", "\n", "\r\n"]),
            past in 1usize..64,
        ) {
            proptest::prop_assume!(!second.is_empty() || !ending.is_empty());
            let (_directory, secret) =
                from_a_file(format!("{first}\n{second}{ending}").as_bytes());
            let refused = secret.line();
            proptest::prop_assert!(
                matches!(refused, Err(Error::NotOneLine { .. })),
                "{:?}",
                refused.map(|_| "a line")
            );
            let (_directory, secret) = from_a_file(&vec![b'x'; LONGEST + past]);
            let refused = secret.line();
            proptest::prop_assert!(
                matches!(refused, Err(Error::TooLong { longest: LONGEST, .. })),
                "{:?}",
                refused.map(|_| "a line")
            );
        }
    }

    /// Verifies: CLI-060 (a rehearsal checks a secret's file without
    /// reading it). Technique: partition over {a file there, none there, a
    /// directory, the terminal, standard input}. Oracle: the file there is
    /// readable and left as it was; the other two files refused as
    /// unreadable, naming the secret; the terminal and standard input left
    /// to `ready`.
    #[test]
    fn a_secret_s_file_is_checked_readable_without_being_read() {
        let (directory, secret) = from_a_file(b"correct horse\n");
        assert!(secret.readable().is_ok());
        assert_eq!(
            std::fs::read(directory.path().join("secret")).expect("read"),
            b"correct horse\n"
        );
        let missing = Secret::new(
            "the passphrase",
            "--passphrase-file",
            Some(&directory.path().join("none")),
        );
        let a_directory = Secret::new(
            "the passphrase",
            "--passphrase-file",
            Some(directory.path()),
        );
        for refused in [missing, a_directory] {
            let error = refused.readable().expect_err("unreadable");
            assert!(matches!(&error, Error::Unreadable { what, .. } if what == "the passphrase"));
        }
        assert!(named("--passphrase-file", None).readable().is_ok());
        assert!(named("--passphrase-file", Some("-")).readable().is_ok());
        // A named pipe: checked without being opened -- an open would wait
        // for its writer, and take the one secret it hands over.
        let pipe = directory.path().join("pipe");
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            pipe.as_path(),
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a named pipe");
        let (sent, checked) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let secret = Secret::new("the passphrase", "--passphrase-file", Some(&pipe));
            sent.send(secret.readable().is_ok())
        });
        assert_eq!(
            atomos_testkit::waited::received(&checked, atomos_testkit::timeout::Timeout::Answer),
            Ok(true),
            "checked, never opened"
        );
    }

    /// Verifies: the recovery key's words and a vault's entry read from a
    /// file as they are. Technique: equivalence -- the text and the bytes
    /// of one file. Oracle: the file's content, byte for byte.
    #[test]
    fn a_secret_s_text_and_bytes_are_the_whole_file() {
        let rows = "1 able    2 baker   3 charlie\n4 delta   5 echo    6 fox\n";
        let (_directory, secret) = from_a_file(rows.as_bytes());
        assert_eq!(secret.text().expect("read").expose_secret(), rows);
        assert_eq!(
            secret.bytes(1024).expect("read").expose_secret(),
            rows.as_bytes()
        );
        assert!(matches!(
            secret.bytes(8),
            Err(Error::TooLong { longest: 8, .. })
        ));
        let (_directory, secret) = from_a_file(&[0xff]);
        assert!(matches!(secret.text(), Err(Error::NotText(_))));
        let missing = Secret::new(
            "the passphrase",
            "--passphrase-file",
            Some(Path::new("/nonexistent/atomos-tui/phrase")),
        );
        let refused = missing.line().expect_err("no such file");
        assert!(matches!(&refused, Error::Unreadable { .. }));
        assert_eq!(
            refused.to_string(),
            "reading the passphrase from /nonexistent/atomos-tui/phrase"
        );
    }

    /// Verifies: nothing reads a secret from standard input nobody named
    /// (CLI-026). Technique: a pipe in place of a terminal. Oracle: the
    /// refusal names the flag and both ways to give it.
    #[test]
    fn a_secret_to_be_typed_is_refused_where_no_terminal_is() {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"correct horse\n").expect("written");
        let secret = named("--passphrase-file", None);
        let refused = secret.typed_on(reader.as_fd()).expect_err("no terminal");
        assert_eq!(
            refused.to_string(),
            "the --passphrase-file is typed on a terminal, and there is no terminal to type it \
             on: name its file with --passphrase-file <PATH>, or give --passphrase-file - to \
             read it from standard input"
        );
    }

    /// What [`answer_from`] answers of `written`, sent down a pipe by a
    /// writer of its own, as a pipe holds only so much; the question said
    /// first.
    fn answered(written: &[u8]) -> Result<String, Error> {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let written = written.to_vec();
        let sending = std::thread::spawn(move || {
            let _ = writer.write_all(&written);
        });
        let mut said = Vec::new();
        let answered = answer_from(
            "the consent",
            "Take it?",
            &["true", "false"],
            reader.as_fd(),
            &mut said,
        );
        drop(reader);
        sending.join().expect("sent");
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
        assert!(matches!(
            answered(&vec![b'x'; LONGEST + 1]),
            Err(Error::TooLong { .. })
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
        match typed("the passphrase", side.as_fd(), &mut Vec::new()) {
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
        // asker said, `EIO`, at the prompt's first setting of the terminal --
        // its settings written as they are, which takes it in the foreground
        // before the echo is turned off --; a line typed before it still
        // waiting, whole; and the settings' modes as they were.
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
        // The terminal side held open over the whole job, as a person's
        // terminal is: a line typed on it before the asker asks, and its
        // settings read before and after.
        let side = atomos_syscall::fs::open(
            terminal.path(),
            atomos_syscall::fs::OFlags::RDWR | atomos_syscall::fs::OFlags::NOCTTY,
            atomos_syscall::fs::Mode::empty(),
        )
        .expect("the terminal side");
        let before = tcgetattr(&side).expect("the terminal's settings before");
        let mut controlling = std::fs::File::from(
            terminal
                .controller
                .try_clone()
                .expect("the controlling side"),
        );
        std::io::Write::write_all(&mut controlling, TYPED).expect("a line typed");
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
            said.contains(&format!(
                "refused: taking the terminal in the foreground: Some({EIO})"
            )),
            "{said}"
        );
        // Nothing read and nothing thrown away: the line typed is waiting,
        // whole.
        assert_eq!(
            atomos_syscall::fs::ioctl_fionread(&side),
            Ok(u32::try_from(TYPED.len()).expect("a short line")),
            "the line typed before the question"
        );
        // The settings as they were: the prompt's first write of them is the
        // one refused, so the echo and the rest of the modes never changed.
        let after = tcgetattr(&side).expect("the terminal's settings after");
        assert_eq!(after.local_modes(), before.local_modes(), "the local modes");
        assert_eq!(after.input_modes(), before.input_modes(), "the input modes");
        drop(controlling);
        drop(terminal);
    }

    /// The line typed on the orphaned asker's terminal before it asks.
    const TYPED: &[u8] = b"typed\n";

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
        let read = typed("the passphrase", side.as_fd(), &mut person)
            .map(|secret| secret.expose_secret().to_owned());
        assert_eq!(read.ok().as_deref(), Some("correct horse"));
        assert_eq!(person.echoed, Some(false), "typed with the echo off");
        assert_eq!(
            person.said, b"the passphrase: \n",
            "the question, and the line Enter ended"
        );
        assert!(echoing(side.as_fd()), "the echo is back");

        let refused = typed("the passphrase", side.as_fd(), &mut Refusing);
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
        let unread = a_line("the passphrase", writer.as_fd());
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
            Error::Unasked("the consent".to_owned()).to_string(),
            "the consent is asked on a terminal, and there is none"
        );
        assert_eq!(
            Error::NotText("the passphrase".to_owned()).to_string(),
            "the passphrase is not UTF-8 text"
        );
        assert_eq!(
            Error::TooLong {
                what: "the secret".to_owned(),
                longest: 8
            }
            .to_string(),
            "the secret is longer than 8 bytes, which no such secret here is"
        );
        assert!(
            Error::TooLong {
                what: "the secret".to_owned(),
                longest: LONGEST
            }
            .to_string()
            .starts_with("the secret is longer than 65536 bytes")
        );
        assert_eq!(
            Error::Untyped(Lacking {
                named: vec![("the passphrase".to_owned(), "--passphrase-file")],
                why: Untyped::Unattended
            })
            .to_string(),
            "the passphrase is typed on a terminal, and --yes says nobody is there to type it: \
             name its file with --passphrase-file <PATH>, or give --passphrase-file - to read it \
             from standard input"
        );
        assert_eq!(
            Error::Untyped(Lacking {
                named: vec![
                    ("the passphrase".to_owned(), "--passphrase-file"),
                    ("the recovery key".to_owned(), "--recovery-key-file")
                ],
                why: Untyped::NoTerminal
            })
            .to_string(),
            "the passphrase and the recovery key are typed on a terminal, and there is no \
             terminal to type them on: name their files with --passphrase-file <PATH> and \
             --recovery-key-file <PATH>, or give one of these flags - to read its secret from \
             standard input"
        );
        assert_eq!(
            Error::StandardInputTwice {
                first: "--passphrase-file",
                second: "--recovery-key-file"
            }
            .to_string(),
            "--passphrase-file - and --recovery-key-file - both name standard input, which gives \
             one of them: name a file for the other (a `-` once in a run)"
        );
        assert_eq!(
            Error::StandardInputIsTheTerminal {
                flag: "--passphrase-file"
            }
            .to_string(),
            "--passphrase-file - names standard input, which is the terminal and would show what \
             is typed: leave --passphrase-file out to type it with the echo off, or name a file"
        );
    }
}
