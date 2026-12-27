// SPDX-License-Identifier: Apache-2.0

//! The one way a program of atomos's starts another and runs it to its end
//! within a bound (decision 0200, "Supervision, in one module"; roadmap
//! M0.294): beneath the CI's driver and the product alike, which link this
//! crate, each naming its own policy over it -- the CI's driver
//! (`atomos_ci::process`), the test kit's runs (`atomos_testkit::run`), the
//! engine's variables and sandbox, the tester's machine and the in-image
//! test daemon. Every one of them starts a program the same way:
//!
//! - **a process group of its own** ([`Started`]), so that the program and
//!   everything it starts end as one; its standard input closed, or given
//!   and closed after it, so that nothing waits for a person. A program
//!   held beside its holder for as long as the holder needs it -- a
//!   machine's hypervisor and its TPM, which `atomos test` and the
//!   harness start -- is started instead with exactly the descriptors it
//!   is handed, `pidfd_spawn(3)`'s, and in its holder's group, so that
//!   whatever ends the holder's group ends it too, a signal no `Drop`
//!   runs for among it ([`Program::start_handed`]);
//! - **its output drained as it comes**, both streams -- apart, or merged
//!   into one pipe as a terminal shows them -- each read as soon as the
//!   kernel says it holds something, so that a program that says much on
//!   one never waits for the other to be read; up to a cap, where the
//!   caller sets one ([`Program::capped`]), past which the program is ended
//!   rather than read further;
//! - **its end heard as an event**: its pidfd (`pidfd_open(2)`) turns
//!   readable as it ends, and one `poll(2)` waits for that, for its output,
//!   for a signal this process noted ([`crate::process::note_signals`]) and
//!   for its caller's [`Stop`], bounded by what is left of its [`Bound`] --
//!   never a look again after a pause;
//! - **its end learnt without reaping it**: until it is reaped, its ID --
//!   its group's -- is no other process's, so that what signals its group
//!   after it ended reaches its group and nothing else; reaped by
//!   `wait4(2)`, which says what it spent of the processor;
//! - **one ending**: past its bound, on its caller's stop, or for an output
//!   past its cap, its group is asked to end (`SIGTERM`) and ended
//!   (`SIGKILL`) a [`GRACE`] later -- a [`RELAYED`] later where a signal
//!   this process noted ends it --, and whatever of its group outlives it
//!   is ended before it is reaped. One that ended by itself is left its
//!   group: what of it ends with it -- a test's profile of its coverage
//!   being written -- is never cut off (the CI's scheduler's rule);
//! - **a declared environment** ([`Environment`]): the caller's own, as a
//!   daemon of the machine's has it; the caller's with its locale and zone
//!   fixed, as the CI's driver starts every program; or exactly a list of
//!   variables, as the engine runs a build's command and a test names a
//!   program's. A caller names variables over its policy; none builds an
//!   environment by hand.
//!
//! Where the bound comes from is the caller's -- the CI's from its stage's
//! runs (decision 0144 point 4), a test's from its category of time, the
//! daemon's and the engine's from the patience they declare: the runner
//! enforces it ([`Clock`]), and draws nothing.
//!
//! A program that leaves its group -- a `setsid(2)`, a daemon's double fork
//! -- is not ended with it: its run still ends at its bound, and what it
//! holds of the output is read no further.
//!
//! Starting a program is refused in every crate by its resolved path --
//! `std::process::Command::new`, and [`Program::new`] beside it -- and
//! `ci/owners.tsv` grants each place that may, with the reason of §3 that
//! lets it: this module is the one place a command is made, and each caller
//! says why it starts a program where it names one.

mod bound;
mod started;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::spawn::Descriptor;

pub use bound::{Bound, Clock, Deadline, GRACE, RELAYED, Stop};
pub use started::{Exit, Said, Started, Streams, Waited};

/// The environment the CI's driver starts every program in, over its own
/// ([`Environment::Fixed`]): text under one locale, time in one zone.
pub const FIXED: [(&str, &str); 2] = [("LC_ALL", "C.UTF-8"), ("TZ", "UTC")];

/// The variables of the caller's locale, which [`FIXED`] replaces.
const LOCALE: &[&str] = &[
    "LANG",
    "LANGUAGE",
    "LC_ADDRESS",
    "LC_COLLATE",
    "LC_CTYPE",
    "LC_IDENTIFICATION",
    "LC_MEASUREMENT",
    "LC_MESSAGES",
    "LC_MONETARY",
    "LC_NAME",
    "LC_NUMERIC",
    "LC_PAPER",
    "LC_TELEPHONE",
    "LC_TIME",
];

/// The variables `cargo run` sets for the program it runs, of the package
/// that holds it, which no program that program starts is to read as its
/// own ([`Environment::Fixed`]): under them cargo-machete takes itself for a
/// package's program, and its arguments for paths -- and the path cargo's
/// own libraries are found on, `LD_LIBRARY_PATH`, under which a started
/// program would load what the starter's build left rather than the
/// machine's. `CARGO`, the cargo that runs, is kept.
const RUNNER: &[&str] = &[
    "CARGO_BIN_NAME",
    "CARGO_CRATE_NAME",
    "CARGO_PRIMARY_PACKAGE",
    "LD_LIBRARY_PATH",
];

/// The beginnings of the names of the other variables of [`RUNNER`]'s kind.
const RUNNER_PREFIXES: &[&str] = &["CARGO_PKG_", "CARGO_MANIFEST_"];

/// Whether `name` is a variable `cargo run` set for the starter.
fn of_the_runner(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    RUNNER.contains(&name.as_ref())
        || RUNNER_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// The environment a program is started in, before the variables its
/// caller names over it ([`Program::env`], [`Program::env_remove`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Environment {
    /// The caller's own, whole: what a program of the machine's that the
    /// machine's own daemon starts has -- the in-image test daemon asking
    /// the machine it answers for, whose buses are that machine's own.
    Machine,
    /// The caller's, but its locale `C.UTF-8` and its time zone UTC
    /// ([`FIXED`]) whatever the person's are, and without what `cargo run`
    /// set for the caller alone: the CI's driver's, so that no check reads
    /// text under another locale than the one it was written for and no
    /// time is said in another zone (decision 0200).
    Fixed,
    /// These variables and nothing else: what a build's command started
    /// from another shell would otherwise differ by, and what a test names
    /// whole -- no bus of the machine's reaches a program so started
    /// (CONTRIBUTING §7).
    Only(Vec<(OsString, OsString)>),
}

impl Environment {
    /// [`Environment::Only`] of `variables`.
    #[must_use]
    pub fn only<I, K, V>(variables: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        Self::Only(
            variables
                .into_iter()
                .map(|(name, value)| (name.as_ref().to_owned(), value.as_ref().to_owned()))
                .collect(),
        )
    }
}

/// What a program is given on its standard input.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Input {
    /// Nothing: closed, so that a program that would ask reads its end.
    Closed,
    /// These bytes, written on a thread of their own, and then its end.
    Given(Vec<u8>),
    /// A pipe its caller writes ([`Started::take_input`]) and closes.
    Kept,
}

/// What of a program's group is left running where the program ended by
/// itself ([`Program::ends_its_group`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leftovers {
    /// Left their own: what of it ends with it is never cut off.
    Kept,
    /// Ended with it, before it is reaped.
    Ended,
}

/// A program to start, and how: its arguments, directory and environment,
/// what it is given on its standard input, and how its output is taken.
#[derive(Debug, Clone)]
pub struct Program {
    file: OsString,
    arguments: Vec<OsString>,
    directory: Option<PathBuf>,
    environment: Environment,
    set: Vec<(OsString, OsString)>,
    removed: Vec<OsString>,
    input: Input,
    merged: bool,
    cap: Option<u64>,
    /// What of its group is left running where it ended by itself.
    leftovers: Leftovers,
}

impl Program {
    /// `program`, to be started in `environment` with no arguments in the
    /// caller's directory, its standard input closed, both its streams
    /// apart and uncapped.
    #[must_use]
    pub fn new(program: impl AsRef<OsStr>, environment: Environment) -> Self {
        Self {
            file: program.as_ref().to_owned(),
            arguments: Vec::new(),
            directory: None,
            environment,
            set: Vec::new(),
            removed: Vec::new(),
            input: Input::Closed,
            merged: false,
            cap: None,
            leftovers: Leftovers::Kept,
        }
    }

    /// An argument more.
    #[must_use]
    pub fn arg(mut self, argument: impl AsRef<OsStr>) -> Self {
        self.arguments.push(argument.as_ref().to_owned());
        self
    }

    /// Arguments more.
    #[must_use]
    pub fn args<I, S>(mut self, arguments: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.arguments.extend(
            arguments
                .into_iter()
                .map(|argument| argument.as_ref().to_owned()),
        );
        self
    }

    /// Started in `directory`.
    #[must_use]
    pub fn current_dir(mut self, directory: impl AsRef<Path>) -> Self {
        self.directory = Some(directory.as_ref().to_owned());
        self
    }

    /// Started in `environment` rather than the one it was named with.
    #[must_use]
    pub fn with_environment(mut self, environment: Environment) -> Self {
        self.environment = environment;
        self
    }

    /// The environment it is started in, before what is named over it.
    #[must_use]
    pub fn environment(&self) -> &Environment {
        &self.environment
    }

    /// A variable set, over its environment's.
    #[must_use]
    pub fn env(mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        let name = name.as_ref().to_owned();
        self.removed.retain(|removed| *removed != name);
        self.set.push((name, value.as_ref().to_owned()));
        self
    }

    /// A variable of its environment not handed on, whether its
    /// environment or an earlier [`Program::env`] has it.
    #[must_use]
    pub fn env_remove(mut self, name: impl AsRef<OsStr>) -> Self {
        let name = name.as_ref().to_owned();
        self.set.retain(|(set, _)| *set != name);
        self.removed.push(name);
        self
    }

    /// Handed `bytes` on its standard input, which is closed after them.
    #[must_use]
    pub fn input(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.input = Input::Given(bytes.into());
        self
    }

    /// Its standard input a pipe its caller writes while it runs
    /// ([`Started::take_input`]): a program answered as it says what it
    /// asks.
    #[must_use]
    pub fn input_kept(mut self) -> Self {
        self.input = Input::Kept;
        self
    }

    /// Its standard error the same pipe as its standard output: what it
    /// says on either is its output, in the order it said it, as a terminal
    /// shows it.
    #[must_use]
    pub fn merged(mut self) -> Self {
        self.merged = true;
        self
    }

    /// Ended, as past its bound, once either of its streams carried more
    /// than `bytes` ([`Waited::Excess`]), and read no further.
    #[must_use]
    pub fn capped(mut self, bytes: u64) -> Self {
        self.cap = Some(bytes);
        self
    }

    /// Its group ended with it however it ends: what it left running there
    /// when it ended by itself is ended too, before it is reaped, so that
    /// nothing it started outlives it -- a command whose answer is all
    /// its caller wants of it. Without, a program that ended by itself is
    /// left its group (decision 0200: what of it ends with it, a profile
    /// of a test's coverage being written, is never cut off).
    #[must_use]
    pub fn ends_its_group(mut self) -> Self {
        self.leftovers = Leftovers::Ended;
        self
    }

    /// Whether a variable of this name is named over its environment, set
    /// or removed ([`Program::env`], [`Program::env_remove`]).
    #[must_use]
    pub fn names_variable(&self, name: impl AsRef<OsStr>) -> bool {
        let name = name.as_ref();
        self.set.iter().any(|(set, _)| set == name)
            || self.removed.iter().any(|removed| removed == name)
    }

    /// The program and its arguments, as a person would type them.
    #[must_use]
    pub fn said(&self) -> String {
        std::iter::once(&self.file)
            .chain(&self.arguments)
            .map(|word| word.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The program's file, as it was named.
    #[must_use]
    pub fn file(&self) -> &OsStr {
        &self.file
    }

    /// Its arguments.
    #[must_use]
    pub fn arguments(&self) -> &[OsString] {
        &self.arguments
    }

    /// The command of this program, its arguments, directory and
    /// environment laid -- and nothing else: its streams and its process
    /// group are its caller's to lay, for a program the caller keeps
    /// running beside it and ends itself (a test's server, a part of the
    /// build sandbox) or turns into (`execve(2)`), which no bound of this
    /// module's ends. A program run to its end is started by
    /// [`Program::start`] or [`Program::output`]; one held beside its
    /// holder with exactly the descriptors it is handed, a machine's QEMU or
    /// its TPM, by [`Program::start_handed`].
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "the one place a command is made (decision 0200, roadmap M0.294): each caller of Program::new says why it starts a program (§3)"
    )]
    pub fn command(&self) -> Command {
        let mut command = Command::new(&self.file);
        command
            .args(&self.arguments)
            .env_clear()
            .envs(self.variables());
        if let Some(directory) = &self.directory {
            command.current_dir(directory);
        }
        command
    }

    /// Its whole environment, each variable once, in the order of their
    /// names: its [`Environment`]'s, and what its caller names over it
    /// ([`Program::env`], [`Program::env_remove`]). The one reckoning of
    /// it, whichever way the program starts: [`Self::command`] lays it
    /// whole, and a program handed its descriptors is given it as it is.
    fn variables(&self) -> BTreeMap<OsString, OsString> {
        let mut variables: BTreeMap<OsString, OsString> = match &self.environment {
            Environment::Machine => std::env::vars_os().collect(),
            Environment::Fixed => std::env::vars_os()
                .filter(|(name, _)| {
                    !LOCALE.iter().any(|locale| name == locale) && !of_the_runner(name)
                })
                .chain(
                    FIXED
                        .iter()
                        .map(|(name, value)| (OsString::from(name), OsString::from(value))),
                )
                .collect(),
            Environment::Only(variables) => variables.iter().cloned().collect(),
        };
        for name in &self.removed {
            variables.remove(name);
        }
        variables.extend(self.set.iter().cloned());
        variables
    }

    /// Started in a process group of its own, its standard input as
    /// [`Program::input`] or [`Program::input_kept`] says, its output where
    /// `streams` says, `prepared` laying what else its caller lays on the
    /// command -- a jobserver's descriptors -- before it starts.
    ///
    /// # Errors
    ///
    /// Where it, or a pipe for it, could not be made: what the kernel said.
    pub fn start(
        &self,
        streams: Streams,
        prepared: impl FnOnce(&mut Command),
    ) -> Result<Started, std::io::Error> {
        let mut command = self.command();
        command.process_group(0);
        prepared(&mut command);
        Started::spawned(self, command, streams)
    }

    /// Started by `pidfd_spawn(3)` ([`crate::spawn`]) with exactly
    /// `descriptors` -- its standard input, output and error among them, at
    /// 0, 1 and 2 -- and no other descriptor of this process's, by its
    /// file's path and never along `PATH`, in its directory and its
    /// environment: a program held beside its holder for as long as the
    /// holder needs it -- a machine's hypervisor, its TPM -- rather than run
    /// to its end at once.
    ///
    /// It stays in its holder's process group, so that what ends that
    /// group ends it with its holder: `Ctrl-C` at a terminal, or the end
    /// the CI's driver gives a test's group at its bound. A program in a
    /// group of its own would outlive a holder that a signal ended, which
    /// runs no `Drop`. So it is signalled by itself, never as a group, and
    /// what it starts is its own to end. No bound holds it until its
    /// holder asks one ([`Started::wait`]); its pidfd is the holder's to
    /// wait on beside other things ([`Started::pidfd`]); what it says goes
    /// where its descriptors say, which the runner reads nothing of.
    /// Dropped before it was reaped, it is killed and reaped, as every
    /// program started is.
    ///
    /// # Errors
    ///
    /// [`std::io::ErrorKind::InvalidInput`] where it was given an input
    /// ([`Program::input`], [`Program::input_kept`]), its streams were
    /// [merged](Program::merged) or [capped](Program::capped) -- each is a
    /// pipe of the runner's, and a program handed its descriptors has none
    /// --, it was to [end its group](Program::ends_its_group), which it
    /// does not lead, or a word of its, an argument, a variable or its
    /// directory, holds a zero byte, which no C string it is handed carries; what the C
    /// library answered the start with -- [`crate::Errno::NOENT`] where the
    /// program or its directory is not there; and where its ID cannot be
    /// read from procfs (`proc_pid_fdinfo(5)`), which no machine without
    /// it gives.
    pub fn start_handed(&self, descriptors: &[Descriptor<'_>]) -> Result<Started, std::io::Error> {
        Started::handed(self, descriptors)
    }

    /// Run to its end within `within` by the clock, or until `stop` is set,
    /// its output kept ([`Streams::Piped`]).
    ///
    /// # Errors
    ///
    /// Where it could not be started or followed, or did not come to its
    /// own end: [`Error`] says which.
    pub fn output(&self, within: Bound, stop: Option<&Stop>) -> Result<Said, Error> {
        let mut started = self
            .start(Streams::Piped, |_| {})
            .map_err(|source| Error::Start {
                program: self.said(),
                source,
            })?;
        let mut clock = within.clock();
        started.output(&mut *clock, stop)
    }
}

/// Why a program was not run to its own end.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It could not be started.
    #[error("{program} could not be started")]
    Start {
        /// The program, with its arguments.
        program: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// It could not be waited for, or what it said could not be read.
    #[error("{program} could not be waited for")]
    Wait {
        /// The program, with its arguments.
        program: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// It ran past its bound, and was ended.
    #[error("{program} ran past its deadline of {} s and was ended", within.as_secs())]
    Overran {
        /// The program, with its arguments.
        program: String,
        /// Its bound.
        within: std::time::Duration,
        /// What it had said by then: its output, then its errors.
        said: Vec<u8>,
    },
    /// This process noted a signal while it ran, and ended it.
    #[error(
        "{program} was ended, as the program that started it was asked to end by signal {signal}"
    )]
    Interrupted {
        /// The program, with its arguments.
        program: String,
        /// The signal's number.
        signal: i32,
    },
    /// Its caller's stop was set while it ran, and it was ended.
    #[error("{program} was ended, as the job that started it was asked to end")]
    Stopped {
        /// The program, with its arguments.
        program: String,
    },
    /// It said more than its cap, and was ended.
    #[error("{program} said more than {cap} bytes on one stream and was ended")]
    Excess {
        /// The program, with its arguments.
        program: String,
        /// Its cap.
        cap: u64,
    },
}

#[cfg(test)]
mod tests;
