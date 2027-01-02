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
//! Typed, it is read with the terminal's echo off a byte at a time into a
//! buffer of one size from the start, wiped when it goes -- not through the
//! standard library's `stdin`, which keeps a buffer of its own for as long as
//! the program runs, and whose last contents would be the passphrase. Read
//! from a file or standard input it is read whole, into a buffer that never
//! grows ([`atomos_secret::whole`]).
//!
//! ## The terminal put back, whatever comes
//!
//! While the echo is off, the signals of the terminal and of a session's end
//! -- `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGHUP`, `SIGTSTP`, `SIGTTIN` and
//! `SIGTTOU`, those OpenSSH's `readpassphrase(3)` catches -- are held for
//! the prompt by the event loop's one hold of signals
//! ([`atomos_event_loop::ScopedSignals`]: blocked, read from its signalfd
//! and waited for beside the terminal, the mask put back exactly), with no
//! handler: one that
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
//! `atomos` starts its display's clock, a thread made with the first
//! running step, so (`atomos_output::Output::threads_started_by`), and asks
//! on the command's thread, never on one of the machines' it builds at once.
//! The hold reads every other thread's mask, and refuses the prompt
//! ([`Error::Signals`]) where one does not block them.
//!
//! Standard input named `-` that is the terminal is refused: read whole, it
//! would show what is typed.
//!
//! ## The terminal put back at a panic
//!
//! The shipped programs abort at a panic (`panic = "abort"`): no destructor
//! runs then, and a prompt's terminal would be left with its echo off. So
//! while the echo is off, the terminal's settings as they were are kept for
//! the crate's one panic hook ([`PutBackAtAPanic`]), which puts them back
//! before the process ends and then hands the panic on to the hook set
//! before it. A full-screen session that changes the terminal's settings
//! keeps them for the same hook. In a build that unwinds, a panic ends the
//! process only where nothing catches it, so there the hook puts back only
//! what the panicking thread kept, whose destructor would put it back as
//! the panic passes, and leaves the others' prompts as they are -- unless
//! the program said its panics end it, by a hook of its own that aborts
//! ([`panics_end_the_process`]).

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{IsTerminal as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, Once, PoisonError};
use std::thread::ThreadId;
use std::time::Duration;

use atomos_event_loop::{ScopedSignals, Woken};
use atomos_secret::{Buffer, Bytes, SecretBox, SecretString};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::signal::{Masking, SignalSet};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Disposition, Signal};
use atomos_syscall_process::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};

atomos_error::error! {
    /// Why a question got no answer.
    #[derive(Debug)]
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

        /// Nobody answered within the time the question waits.
        #[error("{what} was not answered within {}", minutes(*within))]
        Unanswered {
            /// What was asked.
            what: String,
            /// How long it waited.
            within: Duration,
        },

        /// A secret to be typed, where it cannot be.
        #[error(
            "{what} is typed on a terminal, and {why}: name its file with {flag} <PATH>, or give \
         {flag} - to read it from standard input"
        )]
        Untyped {
            /// The secret.
            what: String,
            /// The flag that names its file.
            flag: &'static str,
            /// Why it cannot be typed.
            why: Untyped,
        },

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

        /// The terminal's signals could not be held while a secret is typed:
        /// another thread of the process does not block them -- one started
        /// outside [`apart`] -- or the kernel refused the hold.
        #[error("the terminal's signals could not be held while a secret is typed")]
        Signals(#[source] atomos_event_loop::Error),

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

        /// More than any answer here is.
        #[error("{what} is longer than {longest} bytes, which no such secret here is")]
        TooLong {
            /// What was asked for.
            what: String,
            /// The most it may be.
            longest: usize,
        },
    }
}

/// Why a secret cannot be typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Untyped {
    /// `--yes` says nobody is there.
    Unattended,
    /// Standard input or standard error is no terminal.
    NoTerminal,
}

impl fmt::Display for Untyped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unattended => "--yes says nobody is there to type it",
            Self::NoTerminal => "there is no terminal to type it on",
        })
    }
}

/// The longest line an answer is, and the longest a passphrase or the
/// recovery key's words are, read from a file.
pub const LONGEST: usize = 64 * 1024;

/// `within` as a person reads it: `a minute`, `30 minutes` -- a part of a
/// minute counted as one.
fn minutes(within: Duration) -> String {
    match within.as_secs().div_ceil(60).max(1) {
        1 => "a minute".to_owned(),
        many => format!("{many} minutes"),
    }
}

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
        match self.opened()? {
            None => self.typed_on(std::io::stdin().as_fd()),
            Some(mut input) => self.line_from(&mut input),
        }
    }

    /// [`Secret::line`] of what `input` holds, read in the place of its file
    /// or standard input: the one reading of the bytes of every secret that
    /// is not typed, which the fuzz target `take_secret` hands any bytes.
    ///
    /// # Errors
    ///
    /// [`Error`]: `input` fails, or what it holds is no text, more than one
    /// line, or longer than [`LONGEST`].
    pub fn line_from(&self, input: &mut impl std::io::Read) -> Result<SecretString, Error> {
        let text = self.text_from(input)?;
        let line = one_line(text.expose_secret());
        if line.contains('\n') {
            return Err(Error::NotOneLine {
                what: self.what.clone(),
                from: self.source.clone(),
            });
        }
        Ok(SecretString::from(line))
    }

    /// A new secret of one line, `proposal` -- a passphrase atomos generated
    /// -- offered as `offered` says it where it is typed: shown on the
    /// terminal before the question, and taken where the person answers
    /// with an empty line. Read from its file or standard input, it is
    /// [`Secret::line`]: nothing is shown there, and an empty line stays an
    /// empty answer.
    ///
    /// # Errors
    ///
    /// As [`Secret::line`].
    pub fn line_or_proposal(
        &self,
        offered: &str,
        proposal: &SecretString,
    ) -> Result<SecretString, Error> {
        let shown = self.typed() && attended();
        if shown {
            // The proposal written as it is, copied into no string of its
            // own that would outlive it unwiped.
            prompt(&format!("{offered}\n\n    "))?;
            prompt(proposal.expose_secret())?;
            prompt(
                "\n\nPress Enter to take it -- typing it once more then shows it is written \
                 down -- or type a passphrase of your own.\n",
            )?;
        }
        Ok(taken(self.line()?, shown, proposal))
    }

    /// A secret of text, as it is: typed as a line, or the whole of the file
    /// or of standard input -- the recovery key's words, in the rows of the
    /// file they were written to.
    ///
    /// # Errors
    ///
    /// As [`Secret::line`], more than one line aside.
    pub fn text(&self) -> Result<SecretString, Error> {
        match self.opened()? {
            None => self.typed_on(std::io::stdin().as_fd()),
            Some(mut input) => self.text_from(&mut input),
        }
    }

    /// [`Secret::text`] of what `input` holds, read in the place of its file
    /// or standard input.
    ///
    /// # Errors
    ///
    /// As [`Secret::line_from`], more than one line aside.
    pub fn text_from(&self, input: &mut impl std::io::Read) -> Result<SecretString, Error> {
        let bytes = self.bytes_from(input, LONGEST)?;
        let text = std::str::from_utf8(bytes.expose_secret())
            .map_err(|_| Error::NotText(self.what.clone()))?;
        Ok(SecretString::from(text))
    }

    /// A secret as its bytes are: typed as a line, at most [`LONGEST`], or
    /// the whole of the file or of standard input, at most `longest` -- a
    /// key, a certificate, a token, as somebody handed it over.
    ///
    /// # Errors
    ///
    /// As [`Secret::line`], more than one line aside.
    pub fn bytes(&self, longest: usize) -> Result<Bytes, Error> {
        match self.opened()? {
            None => self.typed_on(std::io::stdin().as_fd()).map(Bytes::from),
            Some(mut input) => self.bytes_from(&mut input, longest),
        }
    }

    /// [`Secret::bytes`] of what `input` holds, at most `longest`, read in
    /// the place of its file or standard input -- through no buffer of the
    /// standard library's: every byte goes into the one buffer, which is
    /// wiped.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] past `longest`, and [`Error::Unreadable`] where
    /// `input` fails.
    pub fn bytes_from(
        &self,
        input: &mut impl std::io::Read,
        longest: usize,
    ) -> Result<Bytes, Error> {
        atomos_secret::whole(input, longest).map_err(|error| {
            if error.kind() == std::io::ErrorKind::FileTooLarge {
                Error::TooLong {
                    what: self.what.clone(),
                    longest,
                }
            } else {
                self.unreadable(error)
            }
        })
    }

    /// Its file or standard input, opened to be read whole; none where it
    /// is typed.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] where the file cannot be opened or standard
    /// input taken.
    fn opened(&self) -> Result<Option<std::fs::File>, Error> {
        let opened = match &self.source {
            Source::Terminal => return Ok(None),
            Source::File(path) => std::fs::File::open(path),
            Source::StandardInput => atomos_secret::standard_input(),
        };
        opened.map(Some).map_err(|error| self.unreadable(error))
    }

    /// What its file or standard input failed with.
    fn unreadable(&self, source: std::io::Error) -> Error {
        Error::Unreadable {
            what: self.what.clone(),
            from: self.source.clone(),
            source,
        }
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

    /// Typed on `terminal`, with its echo off: refused where it is none.
    fn typed_on(&self, terminal: BorrowedFd<'_>) -> Result<SecretString, Error> {
        if !terminal.is_terminal() {
            return Err(self.untyped(Untyped::NoTerminal));
        }
        typed(&self.what, terminal)
    }

    /// The refusal of a secret that cannot be typed, for `why`.
    fn untyped(&self, why: Untyped) -> Error {
        Error::Untyped {
            what: self.what.clone(),
            flag: self.flag,
            why,
        }
    }
}

/// What a person answered: `proposal` where it was `shown` and the answer
/// is empty, the answer otherwise.
fn taken(typed: SecretString, shown: bool, proposal: &SecretString) -> SecretString {
    if shown && typed.expose_secret().is_empty() {
        SecretString::from(proposal.expose_secret())
    } else {
        typed
    }
}

/// Before the first step: whether every one of `secrets` can be had --
/// each to be typed with a terminal there and nobody saying otherwise
/// (`unattended`, `--yes`), and standard input named for one of them at the
/// most (CLI-026).
///
/// # Errors
///
/// [`Error::Untyped`] for the first that cannot be typed,
/// [`Error::StandardInputIsTheTerminal`] for one that names standard input
/// where that is the terminal, and [`Error::StandardInputTwice`] for a
/// second that names standard input.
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
    for secret in secrets {
        match secret.source {
            Source::Terminal if unattended => return Err(secret.untyped(Untyped::Unattended)),
            Source::Terminal if !attended => return Err(secret.untyped(Untyped::NoTerminal)),
            Source::StandardInput if input_is_terminal => {
                return Err(Error::StandardInputIsTheTerminal { flag: secret.flag });
            }
            Source::Terminal | Source::StandardInput | Source::File(_) => {}
        }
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
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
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
    let now = tcgetattr(terminal).map_err(failed("asking the terminal how it is set"))?;
    tcsetattr(terminal, OptionalActions::Flush, &now)
        .map_err(failed("throwing away what was typed before the question"))
}

/// Whether the line typed on `terminal` within `within` is `word`, in
/// full: waited for as a secret's line is ([`a_typed_line`]), beside the
/// time the question waits where a secret's waits beside the terminal's
/// signals.
fn answered_within(
    question: &str,
    word: &str,
    within: Duration,
    terminal: BorrowedFd<'_>,
) -> Result<bool, Error> {
    let Ok(typed) = a_typed_line(question, terminal, &Within(within))? else {
        return Err(Error::Unanswered {
            what: question.to_owned(),
            within,
        });
    };
    // An empty word is none: Enter alone never confirms.
    Ok(!word.is_empty() && typed.expose_secret().trim() == word)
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

/// The line the person ended -- with Enter, or a signal -- which the echo
/// did not show.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-tui is the one crate that asks a person, on the terminal (CONTRIBUTING.md §6b)"
)]
fn line_ended() {
    let _ = writeln!(std::io::stderr());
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
fn failed<E: Into<std::io::Error>>(what: impl Into<String>) -> impl FnOnce(E) -> Error {
    move |error| Error::Terminal {
        what: what.into(),
        source: error.into(),
    }
}

/// `what`, typed on `terminal` with its echo off, the terminal's signals
/// waited for beside it: one that comes puts the terminal back and acts as
/// it would have, and where the process goes on -- continued after a stop,
/// or the signal ignored -- the question is asked again.
fn typed(what: &str, terminal: BorrowedFd<'_>) -> Result<SecretString, Error> {
    loop {
        let held = Held::taken(terminal)?;
        let asked = prompt(&format!("{what}: ")).and_then(|()| a_typed_line(what, terminal, &held));
        drop(held);
        line_ended();
        match asked? {
            Ok(line) => return Ok(line),
            Err((signal, disposition)) => {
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

/// `signal`, which came while the echo was off and is the terminal's again,
/// acted on as it would have been, by its `disposition` when the prompt was
/// taken: raised again, unless the process ignored it -- the scope's
/// signalfd took it in place of the action it would have had. A handler's
/// signal goes to the handler.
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
/// held for its scope by the event loop's one hold of signals
/// ([`atomos_event_loop::ScopedSignals`]: one blocked before is the
/// caller's, neither read nor lifted) -- the terminal put back as it was
/// when it goes, whatever ended the prompt, and then the mask.
struct Held<'a> {
    terminal: BorrowedFd<'a>,
    /// The terminal's settings before.
    was: Termios,
    /// The same, kept for the panic hook while the echo is off.
    _put_back: PutBackAtAPanic,
    /// The terminal's signals, held; dropped after the terminal is put
    /// back, as a field is after its holder's `drop`.
    signals: ScopedSignals,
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
        let found: Result<Vec<_>, Error> = TERMINAL_SIGNALS
            .iter()
            .map(|signal| {
                atomos_syscall_process::process::signal_disposition(*signal)
                    .map(|disposition| (*signal, disposition))
                    .map_err(failed("asking what the signal does"))
            })
            .collect();
        let found = found?;
        let settings = tcgetattr(terminal).map_err(failed("asking the terminal how it is set"))?;
        tcsetattr(terminal, OptionalActions::Flush, &settings)
            .map_err(failed("taking the terminal in the foreground"))?;
        // Kept for the panic hook before the echo goes off: a panic in any
        // thread from here puts it back, where the shipped build aborts and
        // `Drop` never runs.
        let put_back = PutBackAtAPanic::new(terminal, &settings)?;
        // Held only where every other thread of the process blocks them
        // already, which the hold reads rather than believes: a thread that
        // does not would take one and its default action, the echo still
        // off (`apart`).
        let signals = ScopedSignals::new(&TERMINAL_SIGNALS).map_err(Error::Signals)?;
        // Held from here, as the terminal is: a refusal to silence it puts
        // back the settings it has and the mask.
        let mut held = Self {
            terminal,
            was: settings,
            _put_back: put_back,
            signals,
            found,
        };
        held.was = silence(terminal)?;
        Ok(held)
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
    /// The terminal first; then, as its fields go, the panic hook's copy
    /// and the mask: a signal let through acts on a terminal as it was.
    fn drop(&mut self) {
        restore(self.terminal, &self.was);
    }
}

/// What a typed line is waited for beside: what ends the wait before the
/// line is there, and how.
trait Beside {
    /// What ended the wait.
    type Ended;

    /// The wait before the next byte of a line on `terminal`, `first` or
    /// not: `None` where the terminal is ready to be read.
    fn woken(
        &self,
        what: &str,
        terminal: BorrowedFd<'_>,
        first: bool,
    ) -> Result<Option<Self::Ended>, Error>;
}

impl Beside for Held<'_> {
    /// The signal, before the line was whole, and what it did when the
    /// prompt was taken.
    type Ended = (Signal, Disposition);

    /// The terminal's signals the prompt holds, waited for before every
    /// byte: the line is waited for as long as it takes.
    fn woken(
        &self,
        _: &str,
        terminal: BorrowedFd<'_>,
        _: bool,
    ) -> Result<Option<Self::Ended>, Error> {
        match self
            .signals
            .waited_beside(terminal, PollFlags::IN)
            .map_err(Error::Signals)?
        {
            Woken::Signal(signal) => Ok(Some((signal, self.disposition(signal)))),
            Woken::Ready => Ok(None),
        }
    }
}

/// The time a question waits for its line: a terminal hands a line over
/// once it is ended, so the time bounds the wait for its first byte, and
/// the line is whole then; one begun and never ended is none.
struct Within(Duration);

impl Beside for Within {
    /// The time passed with no line.
    type Ended = ();

    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    fn woken(
        &self,
        what: &str,
        terminal: BorrowedFd<'_>,
        first: bool,
    ) -> Result<Option<()>, Error> {
        if !first {
            return Ok(None);
        }
        let mut waited = [PollFd::new(&terminal, PollFlags::IN)];
        let ready = atomos_syscall::event::poll(
            &mut waited,
            Some(&atomos_syscall::time::Timespec::from(self.0)),
        )
        .map_err(failed(format!("waiting for {what}")))?;
        Ok((ready == 0).then_some(()))
    }
}

/// One line typed on `terminal`, read a byte at a time into secret memory
/// as it is ready, or what ended the wait for it first (`beside`): one of
/// the terminal's signals a secret's prompt holds, or the time a question
/// beside a log waits. Each is one wait for a typed line, the secret kept
/// in its box either way.
fn a_typed_line<B: Beside>(
    what: &str,
    terminal: BorrowedFd<'_>,
    beside: &B,
) -> Result<Result<SecretString, B::Ended>, Error> {
    // Made once at its bound, so that it never grows.
    let mut line = Buffer::with_capacity(LONGEST);
    let mut kept_byte = SecretBox::<[u8; 1]>::default();
    let byte = kept_byte.expose_secret_mut();
    loop {
        if let Some(ended) = beside.woken(what, terminal, line.is_empty())? {
            return Ok(Err(ended));
        }
        match next_byte(what, terminal, byte, line.len())? {
            Some(b'\n') | None => break,
            Some(read) => line.push(read),
        }
    }
    let text =
        std::str::from_utf8(line.expose_secret()).map_err(|_| Error::NotText(what.to_owned()))?;
    Ok(Ok(SecretString::from(one_line(text))))
}

/// A terminal's settings kept for the crate's one panic hook while this
/// lives, put back by it should the process panic before this goes -- in
/// any thread, where the panic ends the process ([`panics_end_the_process`]),
/// and otherwise in the thread that kept them: the shipped programs abort at a panic and run no
/// destructor, so a holder that changed the settings -- a secret's prompt,
/// a full-screen session -- would leave the terminal as it set it. What
/// puts them back otherwise is its holder's, when it is done; this only
/// keeps them. Kept ones are put back the last first, so that the first
/// settings kept are the terminal's at the end.
///
/// The hook is set once, at the first one kept, and hands every panic on
/// to the hook set before it; it puts back nothing while none is kept.
#[derive(Debug)]
pub struct PutBackAtAPanic {
    /// Which of [`KEPT`]'s entries is its own.
    number: u64,
}

/// The settings kept for the panic hook, each with the thread that kept
/// it and a descriptor of its own of the terminal it is of, and the number
/// the next one is kept by.
static KEPT: Mutex<(u64, Kept)> = Mutex::new((0, Vec::new()));

/// Each terminal's settings kept: its number, the thread that kept it, the
/// terminal and its settings.
type Kept = Vec<(u64, ThreadId, OwnedFd, Termios)>;

/// The panic hook set, once.
static HOOKED: Once = Once::new();

/// Whether a panic ends the process: as it is built, or as its program
/// said ([`panics_end_the_process`]).
static ENDING: AtomicBool = AtomicBool::new(cfg!(panic = "abort"));

/// Said by a program built to unwind whose panics end it all the same -- a
/// hook of its own that aborts, set before the first settings are kept:
/// from now on the panic hook puts back every terminal's settings kept, as
/// in a build that aborts, and not only the panicking thread's.
pub fn panics_end_the_process() {
    ENDING.store(true, Ordering::SeqCst);
}

impl PutBackAtAPanic {
    /// `was`, the settings `terminal` had, kept for the panic hook.
    ///
    /// # Errors
    ///
    /// [`Error::Terminal`] where no descriptor of the terminal of its own
    /// could be had for the hook, which then puts nothing back.
    pub fn new(terminal: BorrowedFd<'_>, was: &Termios) -> Result<Self, Error> {
        let own = terminal
            .try_clone_to_owned()
            .map_err(failed("keeping the terminal for a panic"))?;
        HOOKED.call_once(|| {
            let before = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |panicked| {
                put_back_at_a_panic();
                before(panicked);
            }));
        });
        let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
        let number = kept.0;
        kept.0 += 1;
        kept.1
            .push((number, std::thread::current().id(), own, *was));
        Ok(Self { number })
    }
}

impl Drop for PutBackAtAPanic {
    /// No longer kept: its holder put the terminal back.
    fn drop(&mut self) {
        KEPT.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .retain(|(number, ..)| *number != self.number);
    }
}

/// The panic hook's work: every terminal's settings kept, where the panic
/// ends the process, and otherwise those the panicking thread kept, put
/// back the last first.
fn put_back_at_a_panic() {
    let ending = ENDING.load(Ordering::SeqCst);
    let panicking = std::thread::current().id();
    let kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    for (_, thread, terminal, was) in kept.1.iter().rev() {
        if ending || *thread == panicking {
            restore(terminal.as_fd(), was);
        }
    }
}

/// The next byte of `input` into `byte`, a line of `had` bytes so far:
/// `None` at the end of input.
fn next_byte(
    what: &str,
    input: BorrowedFd<'_>,
    byte: &mut [u8; 1],
    had: usize,
) -> Result<Option<u8>, Error> {
    loop {
        match atomos_syscall::io::read(input, byte) {
            Ok(0) => return Ok(None),
            Ok(_) if byte[0] != b'\n' && had == LONGEST => {
                return Err(Error::TooLong {
                    what: what.to_owned(),
                    longest: LONGEST,
                });
            }
            Ok(_) => return Ok(Some(byte[0])),
            Err(Errno::INTR) => {}
            Err(error) => {
                return Err(Error::Terminal {
                    what: format!("reading {what}"),
                    source: error.into(),
                });
            }
        }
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
    use std::io::Write as _;
    use std::os::fd::{AsFd as _, BorrowedFd};
    use std::path::Path;

    use atomos_secret::{Bytes, SecretString};
    use atomos_syscall_process::termios::{LocalModes, tcgetattr};

    use super::{
        Beside, Error, LONGEST, PutBackAtAPanic, Secret, Source, Untyped, a_typed_line,
        answered_within, confirm_beside_a_log_on, confirm_from, flushed, one_line, ready_as,
        silence, taken,
    };

    /// A secret named `flag`, read from `value`.
    fn named(flag: &'static str, value: Option<&str>) -> Secret {
        Secret::new(format!("the {flag}"), flag, value.map(Path::new))
    }

    /// Verifies: CLI-026, CLI-030. Technique: partition. Oracle: specification.
    /// A secret comes from a terminal, a named file or `-`, standard input once
    /// in a run: {typed with a terminal, typed under `--yes`, typed with no
    /// terminal, a file, `-`, `-` twice, `-` twice under one flag, files only
    /// under `--yes`, `-` that is the terminal}, each held to the rules' text.
    #[test]
    fn a_secret_s_source_is_checked_before_the_first_step() {
        let typed = named("--passphrase-file", None);
        let file = named("--passphrase-file", Some("phrase"));
        let piped = named("--passphrase-file", Some("-"));
        let words = named("--recovery-key-file", Some("-"));
        let words_from_a_file = named("--recovery-key-file", Some("words"));
        assert!(ready_as(&[&typed], false, (true, true)).is_ok());
        assert!(matches!(
            ready_as(&[&file, &typed], true, (true, true)),
            Err(Error::Untyped {
                flag: "--passphrase-file",
                why: Untyped::Unattended,
                ..
            })
        ));
        assert!(matches!(
            ready_as(&[&typed], false, (false, false)),
            Err(Error::Untyped {
                why: Untyped::NoTerminal,
                ..
            })
        ));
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

    /// Verifies: CLI-026. Technique: partition, boundary. Oracle: specification.
    /// A flag's value names a secret's source: none the terminal, `-` standard
    /// input, anything else a file, `./-` among them, the boundary; the source
    /// named, and how it is said.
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
        assert!(matches!(
            ready_as(&[&again], true, (true, true)),
            Err(Error::Untyped {
                flag: "--passphrase-file",
                ..
            })
        ));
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

    /// Verifies: CLI-030. Technique: boundary. Oracle: specification.
    /// A passphrase from a file, on its line's end -- none, a newline, a
    /// carriage return and a newline, a second line: the file holds one line,
    /// its end not part of it.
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
        /// Verifies: CLI-030. Technique: property. Oracle: relation.
        /// A passphrase from a file is its one line: any text with no line's
        /// end in it, not ending in a carriage return, and each way a script
        /// ends a line; the text as written, read back whole.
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

        /// Verifies: CLI-030. Technique: property. Oracle: specification.
        /// A passphrase is one line, and no more than a secret holds: any two
        /// lines, the second or an end after it there, and any length past the
        /// longest; each refused as more than one line, or as too long.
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

        /// Verifies: CLI-030. Technique: property. Oracle: invariant.
        /// Whatever a secret's file holds, it is read as its one line or
        /// refused, and nothing else: any bytes -- the reader's whole input
        /// space, beside the fuzz target `take_secret`, which hands the one
        /// reading of bytes here whatever AFL writes. A line read is the
        /// bytes as UTF-8 without the end that ends them, and holds no
        /// newline; anything else is refused as not text, as more than one
        /// line, or as too long.
        #[test]
        fn any_bytes_are_one_line_of_text_or_refused(
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..96),
        ) {
            let (_directory, secret) = from_a_file(&bytes);
            match secret.line() {
                Ok(read) => {
                    let text = std::str::from_utf8(&bytes).expect("a line read is text");
                    // The ends a line is written with: a script's of
                    // elsewhere, a newline, or a carriage return alone.
                    let line = ["\r\n", "\n", "\r"]
                        .iter()
                        .find_map(|end| text.strip_suffix(end))
                        .unwrap_or(text);
                    proptest::prop_assert_eq!(read.expose_secret(), line);
                    proptest::prop_assert!(!line.contains('\n'));
                }
                Err(refused) => proptest::prop_assert!(
                    matches!(
                        refused,
                        Error::NotText(_) | Error::NotOneLine { .. } | Error::TooLong { .. }
                    ),
                    "{}",
                    atomos_error::said(&refused)
                ),
            }
        }
        /// Verifies: CLI-030. Technique: property. Oracle: relation.
        /// What the fuzz target `take_secret` reads -- any bytes, handed to
        /// [`Secret::line_from`], [`Secret::text_from`] and
        /// [`Secret::bytes_from`] -- is what a secret's file holding them
        /// reads as: each line, text or bytes the same, and each refusal
        /// said the same. A way in that read otherwise would fuzz a reader
        /// no secret goes through.
        #[test]
        fn the_fuzz_target_s_bytes_read_as_a_secret_s_file_holding_them(
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..96),
            longest in 0_usize..100,
        ) {
            let (_directory, secret) = from_a_file(&bytes);
            let said = |read: Result<String, Error>| {
                read.map_err(|refused| atomos_error::said(&refused))
            };
            proptest::prop_assert_eq!(
                said(secret.line().map(|line| line.expose_secret().to_owned())),
                said(
                    secret
                        .line_from(&mut bytes.as_slice())
                        .map(|line| line.expose_secret().to_owned())
                )
            );
            proptest::prop_assert_eq!(
                said(secret.text().map(|text| text.expose_secret().to_owned())),
                said(
                    secret
                        .text_from(&mut bytes.as_slice())
                        .map(|text| text.expose_secret().to_owned())
                )
            );
            let bytes_said = |read: Result<Bytes, Error>| {
                read.map(|read| read.expose_secret().to_vec())
                    .map_err(|refused| atomos_error::said(&refused))
            };
            proptest::prop_assert_eq!(
                bytes_said(secret.bytes(longest)),
                bytes_said(secret.bytes_from(&mut bytes.as_slice(), longest))
            );
        }
    }

    /// Verifies: CLI-060. Technique: partition. Oracle: specification.
    /// A rehearsal checks a secret's file without reading it: {a file there,
    /// none there, a directory, the terminal, standard input}; the file there
    /// is readable and left as it was; the other two files refused as
    /// unreadable, naming the secret; the terminal and standard input left to
    /// `ready`.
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
            checked.recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration()),
            Ok(true),
            "checked, never opened"
        );
    }

    /// Verifies: CLI-026. Technique: partition. Oracle: specification.
    /// The recovery key's words and a vault's entry read from a file as they
    /// are: the text and the bytes of one file; the file's content, byte for
    /// byte.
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
        // A directory named for the file opens, and its reading fails: the
        // refusal the read's, as the open's is.
        let directory = tempfile::tempdir().expect("a directory");
        let named = Secret::new(
            "the passphrase",
            "--passphrase-file",
            Some(directory.path()),
        );
        for refused in [
            named.bytes(LONGEST).map(|_| ()),
            named.text().map(|_| ()),
            named.line().map(|_| ()),
        ] {
            assert!(
                matches!(&refused, Err(Error::Unreadable { .. })),
                "{:?}",
                refused.map_err(|refused| atomos_error::said(&refused))
            );
        }
    }

    /// Verifies: CLI-026. Technique: partition. Oracle: specification.
    /// Nothing reads a secret from standard input nobody named: a pipe in place
    /// of a terminal; the refusal names the flag and both ways to give it.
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

    /// Verifies: CLI-030. Technique: boundary. Oracle: specification.
    /// A line read from an input holds at most [`LONGEST`] bytes before its
    /// end, as a secret's does: at the bound it is read -- and is no word
    /// --, one byte past it refused as too long, naming what was asked.
    /// Read from a file, as more than a pipe holds.
    #[test]
    fn a_line_past_the_bound_is_refused_and_one_at_it_read() {
        let from_a_file = |written: &[u8]| {
            let mut file = tempfile::tempfile().expect("a file");
            file.write_all(written).expect("written");
            std::io::Seek::rewind(&mut file).expect("rewound");
            confirm_from("Delete the key?", "delete", file.as_fd())
        };
        let mut at_the_bound = vec![b'y'; LONGEST];
        at_the_bound.push(b'\n');
        assert_eq!(from_a_file(&at_the_bound).ok(), Some(false));
        match from_a_file(&vec![b'y'; LONGEST + 1]) {
            Err(Error::TooLong {
                what,
                longest: LONGEST,
            }) => assert_eq!(what, "Delete the key?"),
            other => panic!(
                "{:?}",
                other.map_err(|refused| atomos_error::said(&refused))
            ),
        }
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

    /// Waits until a line written on the controller is one the terminal
    /// side hands over: a pseudo-terminal passes what is typed on in its
    /// own time, and a test that flushes or asks before then races it.
    fn arrived(side: &std::fs::File) {
        assert!(
            atomos_testkit::peers::readable(side, atomos_testkit::timeout::Timeout::Answer),
            "the line typed arrived"
        );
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

    /// Verifies: REQ-VAULT-362. Technique: state-transition. Oracle:
    /// observation -- the terminal's own `ECHO` flag, read back from the
    /// kernel. In this build, which unwinds, a panic of another thread,
    /// which ends that thread alone, leaves the settings kept as they are;
    /// those of the panicking thread are put back -- here a panic it unwinds
    /// from, the hook running as it runs before an abort -- and nothing is
    /// put back once they are no longer kept.
    #[test]
    fn a_panic_while_the_settings_are_kept_puts_them_back() {
        let (_controller, side) = pseudo_terminal();
        let was = silence(side.as_fd()).expect("the echo off");
        let kept = PutBackAtAPanic::new(side.as_fd(), &was).expect("kept");
        assert!(!echoing(side.as_fd()), "the echo is off");
        let beside = std::thread::spawn(|| panic!("a panic of another thread"));
        assert!(beside.join().is_err());
        assert!(
            !echoing(side.as_fd()),
            "another thread's panic ended it alone"
        );
        let panicked = std::panic::catch_unwind(|| panic!("a panic while the echo is off"));
        assert!(panicked.is_err());
        assert!(echoing(side.as_fd()), "the hook put the echo back");
        drop(kept);
        let _ = silence(side.as_fd()).expect("the echo off again");
        let panicked = std::panic::catch_unwind(|| panic!("a panic with nothing kept"));
        assert!(panicked.is_err());
        assert!(!echoing(side.as_fd()), "nothing kept, nothing put back");
    }

    /// A wait beside a typed line that waits for nothing: the line read at
    /// once.
    struct Unwaited;

    impl Beside for Unwaited {
        type Ended = ();

        fn woken(&self, _: &str, _: BorrowedFd<'_>, _: bool) -> Result<Option<()>, Error> {
            Ok(None)
        }
    }

    #[test]
    fn a_secret_that_cannot_be_read_says_what_was_being_read() {
        // Partition: a descriptor that cannot be read (a pipe's writing
        // end). Oracle: the error names what was asked.
        let (_reader, writer) = std::io::pipe().expect("a pipe");
        let unread = a_typed_line("the passphrase", writer.as_fd(), &Unwaited);
        assert!(matches!(
            &unread,
            Err(Error::Terminal { what, .. }) if what == "reading the passphrase"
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
        let unheld = Error::Signals(atomos_event_loop::Error::Nested);
        assert_eq!(
            unheld.to_string(),
            "the terminal's signals could not be held while a secret is typed"
        );
        assert!(std::error::Error::source(&unheld).is_some());
        assert_eq!(
            Error::TooLong {
                what: "the secret".to_owned(),
                longest: 8
            }
            .to_string(),
            "the secret is longer than 8 bytes, which no such secret here is"
        );
        assert_eq!(
            Error::Untyped {
                what: "the passphrase".to_owned(),
                flag: "--passphrase-file",
                why: Untyped::Unattended
            }
            .to_string(),
            "the passphrase is typed on a terminal, and --yes says nobody is there to type it: \
             name its file with --passphrase-file <PATH>, or give --passphrase-file - to read it \
             from standard input"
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

    /// Verifies: REQ-CRYPTO-152. Technique: decision table. Oracle:
    /// specification -- a proposal is taken only where it was shown and
    /// the answer is empty; an answer typed is the answer, and an empty one
    /// where nothing was shown stays empty (the passphrase rules refuse it).
    #[test]
    fn a_proposal_is_taken_by_an_empty_answer_only_where_it_was_shown() {
        let proposal = SecretString::from("eleven words of the list");
        let said = |typed: &str, shown| {
            taken(SecretString::from(typed), shown, &proposal)
                .expose_secret()
                .to_owned()
        };
        assert_eq!(said("", true), "eleven words of the list");
        assert_eq!(said("my own", true), "my own");
        assert_eq!(said("", false), "");
        assert_eq!(said("my own", false), "my own");
    }
}
