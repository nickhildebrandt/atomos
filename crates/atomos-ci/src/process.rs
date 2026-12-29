// SPDX-License-Identifier: Apache-2.0

//! The one place the workspace's own tasks start a program: CONTRIBUTING
//! §15.15, granted by the owner on 2026-12-20 (decision 0200).
//!
//! §3 forbids starting a program, and the CI's driver cannot do its work
//! without starting cargo, Git and the tools of the stages. So it does it
//! here and nowhere else -- Clippy refuses `std::process::Command::new` in
//! every crate by its resolved path, and `ci/owners.tsv` grants this file
//! alone of the four crates to lift the refusal (CONTRIBUTING §7a rule 17)
//! -- and always the same way:
//!
//! - **a fixed environment**: the caller's, but its locale `C.UTF-8` and
//!   its time zone UTC whatever the person's are, so that no check reads
//!   text under another locale than the one it was written for (defect D3
//!   of the CI research) and no time is said in another zone, and without
//!   what `cargo run` set for the driver alone -- its package's variables
//!   and its libraries' path; the run's mask of permissions is `022`
//!   ([`fixed_mask`]); its soft limit of open descriptors 1024, the one
//!   systemd starts every service with, so that a test is judged under the
//!   limit the product meets whatever the run was started under
//!   ([`fixed_descriptors`]); its temporary directory the caller's, said
//!   with the file system it lies on and handed to every program as
//!   `TMPDIR`, so that a test that makes its files there is judged on a
//!   file system the run names ([`temporary`]); and of the caller's
//!   variables of the
//!   project's own only the inputs [`crate::inputs`] names, so that no
//!   switch of the caller's makes a job write what it judges -- every
//!   program but the two of the driver's own that read them whole
//!   ([`Program::with_the_caller_s_variables`]);
//! - **a process group of its own**, its standard input closed, so that a
//!   job and everything it starts is ended as one ([`Started::end`]), and
//!   nothing waits for a person;
//! - **a deadline**: past it the group is asked to end (`SIGTERM`), and
//!   ended (`SIGKILL`) a [`GRACE`] later -- held without waiting
//!   ([`Started::hold_to`]), at every look of the run that supervises its
//!   jobs side by side, and by a wait for one program alone
//!   ([`Started::wait`]); a job's from its stage's own runs
//!   ([`crate::deadline`]), a program the driver runs for itself from what
//!   it is for -- and on a signal the driver noted, which ends a wait at
//!   once ([`Waited::Interrupted`]), and where the job that started it is
//!   asked to end ([`Program::until`], [`Waited::Stopped`]);
//! - **a program judged by the time of its end**, never by the time of the
//!   look that learnt it: one that ended later than its deadline ran past
//!   it however late the driver looked, and one that ended in time did not
//!   ([`Started::overran`]). The kernel tells no parent when its child
//!   ended -- neither `waitid(2)` nor `wait4(2)` nor `/proc/<pid>/stat`
//!   says it, and taskstats' elapsed time and the process connector's
//!   stamp are for `CAP_NET_ADMIN` alone -- so a thread of its own waits,
//!   blocked in the kernel, for each program's end, and takes the clock as
//!   soon as it runs once the kernel woke it: the end's time, never sooner
//!   than the end and late by no more than that thread's wait for a
//!   processor. A program that ended within that wait before its deadline
//!   is judged past it: a close case goes against the program, never for
//!   it;
//! - **an end learnt without reaping** (`waitid(2)` with `WNOWAIT`): until
//!   the driver reaps a program, its ID -- its group's -- is no other
//!   process's, so that what signals its group after it ended reaches its
//!   group and nothing else;
//! - a program the driver hands its terminal to -- the manual's task --
//!   stays in the driver's group, so that `Ctrl-C` reaches it as it reaches
//!   the driver ([`Program::run_in_place`]);
//! - the driver, as its reaper starts it, leads a group of its own too, so
//!   that what ends the reaper's group -- `kill -KILL -- -<group>`,
//!   `timeout -k` -- ends the reaper alone, whose end the driver hears and
//!   ends its jobs on ([`Program::start_leading_a_group`]);
//! - a process of the driver's own that set a test program's conditions on
//!   itself becomes that program, its group and streams kept
//!   ([`Program::replace_this_process`], the flakes stage's).

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read as _;
use std::os::fd::AsFd as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_syscall_process::Errno;
use atomos_syscall_process::file::fstatfs;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_syscall_process::process::{
    Pid, Signal, WaitId, WaitIdOptions, kill_process_group, noted_signal, wait4, waitid,
};

/// The environment every program is started in, over the caller's.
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

/// The variables `cargo run` sets for the driver, of the package that
/// holds it, which no program of the run is to read as its own: under them
/// cargo-machete takes itself for a package's program, and its arguments
/// for paths -- and the path cargo's own libraries are found on,
/// `LD_LIBRARY_PATH`, under which a job's programs would load what the
/// driver's build left rather than the machine's. `CARGO`, the cargo that
/// runs, is kept. And the driver's own: the reaper it reports to
/// ([`REAPER`]), which a driver a job starts must not take for its own.
const RUNNER: &[&str] = &[
    "CARGO_BIN_NAME",
    "CARGO_CRATE_NAME",
    "CARGO_PRIMARY_PACKAGE",
    "LD_LIBRARY_PATH",
    REAPER,
];

/// The variable the reaper of a run starts its driver with: the reaper's
/// own ID, which the driver checks is its parent's ([`crate::reaper`]).
pub const REAPER: &str = "ATOMOS_CI_REAPER";

/// The beginnings of the names of the other variables of [`RUNNER`]'s kind.
const RUNNER_PREFIXES: &[&str] = &["CARGO_PKG_", "CARGO_MANIFEST_"];

/// Whether `name` is a variable `cargo run` set for the driver.
fn of_the_runner(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    RUNNER.contains(&name.as_ref())
        || RUNNER_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// How long a group asked to end has before it is ended.
pub const GRACE: Duration = Duration::from_secs(10);

/// How long a group asked to end on a signal this process noted has before
/// it is ended: less than the run's [`crate::run::ENDING`], the time a job
/// asked to end has before the run ends it, so that a job of the driver's
/// own ends what it runs before it is ended itself -- what it runs is a
/// group of its own, which the run's end of the job's group never reaches.
pub const RELAYED: Duration = Duration::from_millis(500);

const _: () = assert!(RELAYED.as_millis() < crate::run::ENDING.as_millis());

/// How often a wait looks whether a program ended, at most.
const LOOK: Duration = Duration::from_millis(20);

/// How soon a wait looks again first: the pause doubles from it to
/// [`LOOK`], so that a program of a few milliseconds -- a fuzz target on
/// one input, 965 of them one after another -- is waited for about as long
/// as it runs, not [`LOOK`] each.
const FIRST_LOOK: Duration = Duration::from_millis(1);

/// The mask of permissions every program of the run starts with: `022`, a
/// file the run makes readable by all and written by its owner, whatever
/// the person's own mask is (§13).
pub fn fixed_mask() {
    let _ = atomos_syscall_process::process::umask(0o022);
}

/// The soft limit of open descriptors every program of the run starts with:
/// 1024 -- systemd's default soft limit for every service
/// (`DefaultLimitNOFILE=1024:524288`), so the limit a program on the machine
/// starts with, and `select(2)`'s `FD_SETSIZE`. A test is judged under the
/// limit the product meets, whatever the soft limit the run was started
/// with -- a gate's wrapper gives 524288, a unit or a shell of the
/// person's 1024 -- so that a gate, the release lane and a run by hand
/// judge alike; a test that needs more makes room for itself
/// (`atomos_testkit::descriptors::room_for`). The hard limit is left as it
/// is, so that such a test can; where it is below 1024, the soft limit is
/// the hard one.
pub const DESCRIPTORS: u64 = 1024;

/// The soft limit of `limit` the run sets: [`DESCRIPTORS`], or the hard
/// limit where it is lower; the hard limit as it is.
fn fixed(limit: Rlimit) -> Rlimit {
    Rlimit {
        current: Some(
            limit
                .maximum
                .map_or(DESCRIPTORS, |maximum| maximum.min(DESCRIPTORS)),
        ),
        maximum: limit.maximum,
    }
}

/// The run's soft limit of open descriptors set to [`DESCRIPTORS`], or to
/// the hard limit where it is lower: every program it starts inherits it.
/// Nothing to answer, as [`fixed_mask`] has none: prlimit(2) refuses a
/// read of a process's own limit for no reason, and a soft limit set no
/// higher than the hard one, the hard one unchanged, for none either --
/// EINVAL is a soft limit above the hard one, EPERM a hard one raised.
pub fn fixed_descriptors() {
    let _ = getrlimit(Resource::Nofile).and_then(|limit| setrlimit(Resource::Nofile, fixed(limit)));
}

/// The temporary directory where the caller names none (`TMPDIR` unset or
/// empty), as the standard library's and every C library's.
pub(crate) const TEMPORARY: &str = "/tmp";

/// The file systems a run's temporary directory is named as, by the magic
/// number `statfs(2)` answers for it: linux/magic.h's, and OpenZFS's
/// `ZFS_SUPER_MAGIC`, which lies outside the kernel's tree.
const FILE_SYSTEMS: [(i64, &str); 6] = [
    (0x0102_1994, "tmpfs"),
    (0xEF53, "ext2/3/4"),
    (0x5846_5342, "xfs"),
    (0x2FC1_2FC1, "zfs"),
    (0x9123_683E, "btrfs"),
    (0x794C_7630, "overlayfs"),
];

/// The name of the file system `statfs(2)` answers `magic` for, or its
/// number where it is none of [`FILE_SYSTEMS`].
fn file_system_named(magic: i64) -> String {
    FILE_SYSTEMS
        .iter()
        .find(|(known, _)| *known == magic)
        .map_or_else(
            || format!("the file system of magic number {magic:#x}"),
            |(_, name)| (*name).to_owned(),
        )
}

/// The run's temporary directory -- the caller's `TMPDIR`, or `/tmp`
/// -- and the run's note of it: where it lies and on which file system.
/// Every program the run starts is handed it as `TMPDIR`, so that each
/// makes its files on the one file system the run says: the same tests may
/// be judged on tmpfs at a gate and on XFS in the release lane, and a red
/// of one of them is placed by it. Where the directory cannot be opened,
/// the note says why; the run goes on, as a program would that is handed
/// it.
#[must_use]
pub fn temporary() -> (PathBuf, String) {
    let directory = std::env::var_os("TMPDIR")
        .filter(|named| !named.is_empty())
        .map_or_else(|| PathBuf::from(TEMPORARY), PathBuf::from);
    let said = format!(
        "the run's temporary files: {}, {}",
        directory.display(),
        lying(&directory)
    );
    (directory, said)
}

/// Where `directory` lies, as the run's note says it: on which file system,
/// or why it could not be opened.
pub(crate) fn lying(directory: &Path) -> String {
    match file_system_of(directory) {
        Ok(magic) => format!("on {}", file_system_named(magic)),
        Err(error) => format!("which could not be opened: {}", atomos_error::said(&error)),
    }
}

/// The magic number of the file system `directory` lies on (`statfs(2)`),
/// or why it could not be read.
fn file_system_of(directory: &Path) -> Result<i64, std::io::Error> {
    let opened = File::open(directory)?;
    Ok(fstatfs(opened.as_fd())?.f_type)
}

/// A program to start, and how.
#[derive(Debug, Clone)]
pub struct Program {
    file: OsString,
    arguments: Vec<OsString>,
    directory: Option<PathBuf>,
    set: Vec<(OsString, OsString)>,
    removed: Vec<OsString>,
    input: Option<Input>,
    stop: Option<Arc<AtomicBool>>,
    callers: bool,
    /// The whole environment it is started with, where it is given one: no
    /// variable of the caller's, and none fixed ([`Program::environment`]).
    exactly: Option<Vec<(OsString, OsString)>>,
}

/// What a program reads on its standard input, which is closed where it
/// is given none.
#[derive(Debug, Clone)]
enum Input {
    /// These bytes, written to it through a pipe on a thread of the
    /// caller's.
    Bytes(Vec<u8>),
    /// This file, opened for it as a shell's `<` opens one: what it reads,
    /// and how, is the file's.
    File(PathBuf),
}

/// Why a program could not be started or waited for.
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
    /// It ran past its deadline and was ended.
    #[error("{program} ran past its deadline of {} s and was ended", within.as_secs())]
    Overran {
        /// The program, with its arguments.
        program: String,
        /// The deadline.
        within: Duration,
    },
    /// The driver was asked to end while it ran, and ended it.
    #[error("{program} was ended, as the driver was asked to end by signal {signal}")]
    Interrupted {
        /// The program, with its arguments.
        program: String,
        /// The signal's number.
        signal: i32,
    },
    /// The job that started it was asked to end while it ran, and ended it.
    #[error("{program} was ended, as the job that started it was asked to end")]
    Stopped {
        /// The program, with its arguments.
        program: String,
    },
}

impl Error {
    /// The error of a wait for `program`, the program and its arguments,
    /// that the kernel refused.
    pub(crate) fn unwaited(program: String) -> impl FnOnce(std::io::Error) -> Self {
        move |source| Self::Wait { program, source }
    }

    /// Whether the program was ended because it was asked to end -- the
    /// driver noted a signal, or the job that started it was asked to end:
    /// nothing it was to judge was judged, and its job is cancelled, no
    /// finding of what it ran. A program that ended of itself, by a signal
    /// too, is none of these.
    #[must_use]
    pub const fn asked(&self) -> bool {
        matches!(self, Self::Interrupted { .. } | Self::Stopped { .. })
    }

    /// The error of `program`, the program and its arguments, that could
    /// not be started: what it needed before it could be refused.
    pub(crate) fn unstarted(program: String) -> impl FnOnce(std::io::Error) -> Self {
        move |source| Self::Start { program, source }
    }
}

/// How a wait for a program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waited {
    /// It ended, so.
    Exited(Exit),
    /// It ran past its deadline, and was ended.
    Overran,
    /// The driver noted this signal while it ran, and ended it.
    Interrupted(i32),
    /// The job that started it was asked to end while it ran, and ended
    /// it.
    Stopped,
}

/// How a program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// With this status.
    Code(i32),
    /// Ended by this signal.
    Signal(i32),
}

impl Exit {
    /// How a program the standard library waited for ended.
    pub(crate) fn of(status: std::process::ExitStatus) -> Self {
        status.code().map_or_else(
            || Self::Signal(status.signal().unwrap_or_default()),
            Self::Code,
        )
    }

    /// Whether it ended well: with status 0.
    #[must_use]
    pub fn success(self) -> bool {
        self == Self::Code(0)
    }

    /// The status a shell would report for it: its own, or 128 and the
    /// signal's number.
    #[must_use]
    pub fn status(self) -> i32 {
        match self {
            Self::Code(code) => code,
            Self::Signal(signal) => 128 + signal,
        }
    }
}

/// What a program said, and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// How it ended.
    pub exit: Exit,
    /// Its standard output.
    pub output: Vec<u8>,
    /// Its standard error.
    pub errors: Vec<u8>,
}

impl Program {
    /// `program`, to be started with no arguments in the caller's directory.
    #[must_use]
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            file: program.as_ref().to_owned(),
            arguments: Vec::new(),
            directory: None,
            set: Vec::new(),
            removed: Vec::new(),
            input: None,
            stop: None,
            callers: false,
            exactly: None,
        }
    }

    /// Handed the caller's variables of the project's own (`ATOMOS_*`)
    /// whole, where every other program is handed of them only the inputs
    /// [`crate::inputs::INPUTS`] names: a program of the driver's own that
    /// reads them -- the driver the reaper starts, which takes its inputs
    /// from them ([`crate::reaper`]), and `ci/revision.py`, which refuses a
    /// revision the caller stated otherwise (decision 0068). What the
    /// driver sets itself ([`Program::env`]) every program is handed.
    #[must_use]
    pub fn with_the_caller_s_variables(mut self) -> Self {
        self.callers = true;
        self
    }

    /// Cargo: the one that runs the driver, as it names itself to what it
    /// runs (`CARGO`), or the path's -- held to the committed lock file by
    /// its global `--locked`, before whatever subcommand a caller names, so
    /// that no call of the driver's resolves anew where one forgot it: a
    /// manifest changed without its lock is refused with cargo's own
    /// message. The one program that writes the lock, the base's
    /// `generate-lockfile` ([`crate::verdict`]), starts cargo by
    /// [`Program::new`].
    #[must_use]
    pub fn cargo() -> Self {
        Self::cargo_at(std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")))
    }

    /// The cargo `program`, held to the committed lock by cargo's global
    /// `--locked` before any subcommand -- the one form of every cargo the
    /// driver and its jobs start ([`Program::cargo`], the jobs' cargo found
    /// along `PATH`), so that none hands the flag a second time.
    #[must_use]
    pub fn cargo_at(program: impl AsRef<OsStr>) -> Self {
        Self::new(program).arg("--locked")
    }

    /// Ended by [`Program::output`] once `stop` is set, as a job of the
    /// driver's own is asked to end while the program runs: on another
    /// job's failure, which sends the driver no signal.
    #[must_use]
    pub fn until(mut self, stop: Arc<AtomicBool>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// What it is handed on its standard input, which is closed otherwise.
    #[must_use]
    pub fn input(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.input = Some(Input::Bytes(bytes.into()));
        self
    }

    /// The file `path` as its standard input, opened as it starts, as a
    /// shell's `<` opens one: the bench's commands each read the same
    /// input as their own file, never through a pipe the caller fills
    /// meanwhile, whose writes would share the machine with what is
    /// measured. A file that cannot be opened is a start that failed.
    #[must_use]
    pub fn input_file(mut self, path: impl AsRef<Path>) -> Self {
        self.input = Some(Input::File(path.as_ref().to_owned()));
        self
    }

    /// Its standard input as it starts: closed, a pipe and the bytes to
    /// write into it, or its file opened.
    fn stdin(&self) -> Result<(Stdio, Option<Vec<u8>>), std::io::Error> {
        Ok(match &self.input {
            None => (Stdio::null(), None),
            Some(Input::Bytes(bytes)) => (Stdio::piped(), Some(bytes.clone())),
            Some(Input::File(path)) => (Stdio::from(File::open(path)?), None),
        })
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

    /// A variable set, over the caller's and the fixed ones.
    #[must_use]
    pub fn env(mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.set
            .push((name.as_ref().to_owned(), value.as_ref().to_owned()));
        self
    }

    /// Run under the release of Rust's `release` alone, as rustup's proxies
    /// -- `cargo` and every tool run as its subcommand -- choose a
    /// toolchain: `RUSTUP_TOOLCHAIN`, which outranks every toolchain file
    /// and the one rustup hands the driver when it starts it, and never
    /// installed on the way (`RUSTUP_AUTO_INSTALL`), so that a release the
    /// machine does not hold fails rather than reaching the network.
    #[must_use]
    pub fn under_release(self, release: &str) -> Self {
        self.env("RUSTUP_TOOLCHAIN", release)
            .env("RUSTUP_AUTO_INSTALL", "0")
    }

    /// A variable of the caller's not handed on.
    #[must_use]
    pub fn env_remove(mut self, name: impl AsRef<OsStr>) -> Self {
        self.removed.push(name.as_ref().to_owned());
        self
    }

    /// Started with `environment` and nothing else: neither the caller's
    /// variables nor the fixed ones -- a test program as cargo starts it,
    /// in the environment cargo handed it (decision 0144), which the
    /// program's own tests read as they would under cargo.
    #[must_use]
    pub fn environment<I, K, V>(mut self, environment: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.exactly = Some(
            environment
                .into_iter()
                .map(|(name, value)| (name.as_ref().to_owned(), value.as_ref().to_owned()))
                .collect(),
        );
        self
    }

    /// Whether the caller's variable `name` is not handed on
    /// ([`Self::env_remove`]).
    #[cfg(test)]
    #[must_use]
    pub fn withholds(&self, name: impl AsRef<OsStr>) -> bool {
        self.removed.iter().any(|removed| removed == name.as_ref())
    }

    /// The value the variable `name` is set to over the caller's, the last
    /// one set ([`Self::env`]); none where it is not set.
    #[cfg(test)]
    #[must_use]
    pub fn sets(&self, name: impl AsRef<OsStr>) -> Option<&OsStr> {
        self.set
            .iter()
            .rev()
            .find(|(set, _)| set == name.as_ref())
            .map(|(_, value)| value.as_os_str())
    }

    /// What the program's environment holds of `name` as it starts: the
    /// value it is handed, or none where it is taken out or never set.
    #[cfg(test)]
    #[must_use]
    pub fn holds(&self, name: impl AsRef<OsStr>) -> Option<OsString> {
        self.command()
            .get_envs()
            .find(|(key, _)| *key == name.as_ref())
            .and_then(|(_, value)| value.map(OsStr::to_owned))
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

    /// The command, its environment fixed.
    #[expect(
        clippy::disallowed_methods,
        reason = "the CI's one way to start a program (§15.15): each job's environment is the driver's, both buses closed (atomos_ci::task)"
    )]
    fn command(&self) -> Command {
        let mut command = Command::new(&self.file);
        command.args(&self.arguments);
        if let Some(directory) = &self.directory {
            command.current_dir(directory);
        }
        if let Some(exactly) = &self.exactly {
            command
                .env_clear()
                .envs(exactly.iter().map(|(name, value)| (name, value)));
            return command;
        }
        for name in LOCALE
            .iter()
            .map(OsStr::new)
            .chain(self.removed.iter().map(OsString::as_os_str))
        {
            command.env_remove(name);
        }
        for (name, _) in std::env::vars_os().filter(|(name, _)| {
            of_the_runner(name) || (!self.callers && crate::inputs::withheld(name))
        }) {
            command.env_remove(name);
        }
        // The gate's record of the mutation stage's verdicts reaches no
        // program but the one the driver hands it itself, the mutation job
        // (run::Setting::record): a test, which runs as the gate's own user,
        // is never told where it is.
        command.env_remove(crate::mutation::recorded::RECORD);
        for (name, value) in FIXED {
            command.env(name, value);
        }
        for (name, value) in &self.set {
            command.env(name, value);
        }
        command
    }

    /// Started in a group of its own, its standard input closed after what
    /// [`Program::input`] gave it, what it says written to `log` -- its
    /// output and its errors, in the order it wrote them -- and told the
    /// jobserver's named pipe where `jobserver` is given.
    ///
    /// # Errors
    ///
    /// [`Error::Start`] where it could not be started, or no thread could be
    /// made to watch its end -- then it is ended and reaped at once.
    pub fn start(
        &self,
        log: &File,
        jobserver: Option<&atomos_syscall_process::jobserver::Server>,
    ) -> Result<Started, Error> {
        let started = |source| Error::Start {
            program: self.said(),
            source,
        };
        let mut command = self.command();
        let (stdin, bytes) = self.stdin().map_err(started)?;
        command
            .stdin(stdin)
            .stdout(log.try_clone().map_err(started)?)
            .stderr(log.try_clone().map_err(started)?)
            .process_group(0);
        if let Some(jobserver) = jobserver {
            jobserver.configure(&mut command);
        }
        // Before it starts, so that the time it ran is no less than its own.
        let began = Instant::now();
        let mut child = command.spawn().map_err(started)?;
        // Written on a thread of its own, which ends once the program has
        // read it or has ended: a program that reads late never holds the
        // caller, which waits for it.
        if let Some((mut stdin, bytes)) = child.stdin.take().zip(bytes) {
            std::thread::spawn(move || {
                use std::io::Write as _;
                // A program that stops reading early says why itself.
                let _ = stdin.write_all(&bytes);
            });
        }
        Started::new(self.said(), child, began)
    }

    /// Started in a group of its own, as [`Program::start`] starts it, its
    /// standard input and output closed and its standard error the
    /// caller's: a program whose notes reach whoever reads the caller's
    /// errors as it says them -- the PDF corpus's lay, a slow one's each
    /// minute ([`crate::pdf_corpus`]) -- and whose answer the caller knows
    /// already.
    ///
    /// # Errors
    ///
    /// [`Error::Start`] where it could not be started, or no thread could be
    /// made to watch its end -- then it is ended and reaped at once.
    pub fn start_saying_to_the_caller(&self) -> Result<Started, Error> {
        let mut command = self.command();
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .process_group(0);
        // Before it starts, so that the time it ran is no less than its own.
        let began = Instant::now();
        let child = self.spawned(&mut command)?;
        Started::new(self.said(), child, began)
    }

    /// Run to its end, in a group of its own, its standard input closed
    /// after what [`Program::input`] gave it, what it says kept -- and ended
    /// at `within`.
    ///
    /// # Errors
    ///
    /// Where it could not be started -- or no thread could be made to watch
    /// its end, and it was ended and reaped at once -- or waited for, or
    /// overran.
    pub fn output(&self, within: Duration) -> Result<Said, Error> {
        let mut command = self.command();
        let (stdin, bytes) = self.stdin().map_err(|source| Error::Start {
            program: self.said(),
            source,
        })?;
        command
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        // Before it starts, so that the time it ran is no less than its own.
        let began = Instant::now();
        let mut child = self.spawned(&mut command)?;
        // Written on a thread of its own, while what it says is read: a
        // program that answers as it reads never waits for either.
        let writer = child.stdin.take().zip(bytes).map(|(mut stdin, bytes)| {
            std::thread::spawn(move || {
                use std::io::Write as _;
                // A program that stops reading early says why itself.
                let _ = stdin.write_all(&bytes);
            })
        });
        // Both streams read as they come, so that a program that says much
        // on one never waits for the other to be read.
        let mut output = child.stdout.take().map(drained);
        let mut errors = child.stderr.take().map(drained);
        let mut started = Started::new(self.said(), child, began)?;
        let finished = started.finished(within, self.stop.as_deref());
        if let Some(writer) = writer {
            let _ = writer.join();
        }
        let exit = finished?;
        // Each stream read to its end on its thread; one that panicked
        // read nothing.
        let take = |reader: &mut Option<std::thread::JoinHandle<std::io::Result<Vec<u8>>>>| {
            reader
                .take()
                .map(|reader| reader.join().unwrap_or_else(|_| Ok(Vec::new())))
                .transpose()
                .map(Option::unwrap_or_default)
        };
        Ok(Said {
            exit,
            output: take(&mut output).map_err(Error::unwaited(self.said()))?,
            errors: take(&mut errors).map_err(Error::unwaited(self.said()))?,
        })
    }

    /// Run to its end in the driver's own group, its standard streams the
    /// driver's: a task the driver hands the terminal to, which `Ctrl-C`
    /// reaches as it reaches the driver.
    ///
    /// # Errors
    ///
    /// Where it could not be started or waited for.
    pub fn run_in_place(&self) -> Result<Exit, Error> {
        let mut child = self.start_in_place()?;
        child
            .wait()
            .map(Exit::of)
            .map_err(Error::unwaited(self.said()))
    }

    /// Run to its end in a group of its own, its standard input closed and
    /// its output and errors the driver's, held to its deadline `within` of
    /// its start ([`Started::finished`]): an installer a setup runs
    /// unattended, whose progress a person sees, and which a stalled network
    /// holds no longer than its bound.
    ///
    /// # Errors
    ///
    /// Where it could not be started or waited for; [`Error::Overran`]
    /// where it ran past `within` and was ended; that the driver noted a
    /// signal, or [`Program::until`]'s stop was set, and it was ended.
    pub fn run_in_place_within(&self, within: Duration) -> Result<Exit, Error> {
        let mut command = self.command();
        command.stdin(Stdio::null()).process_group(0);
        // Before it starts, so that the time it ran is no less than its own.
        let began = Instant::now();
        let child = command.spawn().map_err(|source| Error::Start {
            program: self.said(),
            source,
        })?;
        Started::new(self.said(), child, began)?.finished(within, self.stop.as_deref())
    }

    /// Started in the caller's own group, its standard streams the
    /// caller's, and left to the caller to wait for and reap: a program the
    /// caller hands its terminal to ([`Program::run_in_place`]), and a test
    /// program as its stage starts it, the stage reaping what the program
    /// leaves ([`crate::programs::stage`]).
    ///
    /// # Errors
    ///
    /// [`Error::Start`] where it could not be started.
    pub fn start_in_place(&self) -> Result<Child, Error> {
        self.spawned(&mut self.command())
    }

    /// This process become the program (`execve(2)`), in its place: its
    /// ID, its process group and its control group stay what they were,
    /// with the fixed environment every program is started in. A program a
    /// control group is to hold from its first instruction is started so:
    /// the driver, started for it, moves itself into the group and becomes
    /// the program (`cargo xtask __control-groups enter`).
    ///
    /// # Errors
    ///
    /// Why it could not become the program; where it could, nothing returns.
    #[must_use]
    pub fn replace(&self) -> Error {
        Error::Start {
            program: self.said(),
            source: self.command().exec(),
        }
    }

    /// Started as the leader of a process group of its own, its standard
    /// streams the caller's, and left to the caller to wait for: the
    /// driver, as its reaper starts it ([`crate::reaper`]), which a signal
    /// to the reaper's group -- `SIGKILL` included -- does not reach, so
    /// that the reaper outlives it.
    ///
    /// # Errors
    ///
    /// [`Error::Start`] where it could not be started.
    pub fn start_leading_a_group(&self) -> Result<Child, Error> {
        self.spawned(self.command().process_group(0))
    }

    /// This process turned into the program (`execve(2)`), its standard
    /// streams, its group and its parent this process's: a stage on the
    /// way to a program that is to run as though its starter had started it
    /// -- a test program bound to its stage ([`crate::programs::stage`]).
    /// Returns only where the kernel refused, with what it said.
    #[must_use]
    pub fn replace_this_process(&self) -> std::io::Error {
        self.command().exec()
    }

    /// `command`, this program's, started: [`Error::Start`] where it could
    /// not be.
    fn spawned(&self, command: &mut Command) -> Result<Child, Error> {
        command.spawn().map_err(|source| Error::Start {
            program: self.said(),
            source,
        })
    }
}

/// A stream read to its end on a thread of its own.
fn drained(
    mut stream: impl std::io::Read + Send + 'static,
) -> std::thread::JoinHandle<Result<Vec<u8>, std::io::Error>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).map(|_| bytes)
    })
}

/// The thread that waits for a started program's end ([`watcher`]): the
/// time it woke at, or what the kernel answered its wait with.
type Watcher = JoinHandle<Result<Instant, Errno>>;

/// A thread that waits, blocked in the kernel, for the end of the program
/// `pid` (`waitid(2)` with `WNOWAIT`, which leaves it unreaped), and takes
/// the clock as soon as it runs once the kernel woke it.
///
/// # Errors
///
/// Why the thread could not be made: the processes and threads the
/// machine allows are all taken, or the memory for its stack is not there.
fn watcher(pid: Pid) -> Result<Watcher, std::io::Error> {
    std::thread::Builder::new().spawn(move || {
        waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )
        .map(|_| Instant::now())
    })
}

/// A program started in a group of its own. Dropped before it was reaped
/// -- the driver gave up on it, on an error of its own --, its group is
/// ended and it is reaped: nothing the driver started outlives the value
/// that holds it, a reaper or none.
#[derive(Debug)]
pub struct Started {
    said: String,
    child: Child,
    /// Its group: its own ID, as it leads it.
    group: Option<Pid>,
    /// When it was asked to start: before it was.
    began: Instant,
    /// The thread that waits for its end, blocked in the kernel
    /// (`waitid(2)` with `WNOWAIT`, which leaves it unreaped), and takes
    /// the clock as soon as it runs once the kernel woke it -- a handler of
    /// the driver's restarts the wait (`SA_RESTART`), as it restarts
    /// `wait4(2)`'s: the end's time, or what the
    /// kernel answered the wait with, until [`Started::ended`] learns its
    /// end; none for a program without an ID.
    watcher: Option<Watcher>,
    /// When it ended, once that is learnt: the watcher's time, or for a
    /// program without an ID the time of the look that learnt it.
    time_of_end: Option<Instant>,
    /// Whether it was reaped: its ID, and its group's, then no longer its
    /// own to signal.
    reaped: bool,
    /// Whether the driver asked it to end, or ended it, before it had.
    asked: bool,
    /// When its group was asked to end as it ran past its deadline.
    overran: Option<Instant>,
    /// What it spent of the processor, once reaped.
    processor: Option<Duration>,
}

impl Drop for Started {
    fn drop(&mut self) {
        if !self.reaped {
            self.kill();
            let _ = self.waited();
        }
    }
}

impl Started {
    /// `child`, started as `said` says, in a group of its own, asked to
    /// start at `began`.
    ///
    /// # Errors
    ///
    /// [`Error::Start`] where no thread could be made to watch it
    /// ([`watcher`]); `child` and its group are ended and reaped then.
    fn new(said: String, child: Child, began: Instant) -> Result<Self, Error> {
        let group = Pid::from_child(child.id());
        Self::watched(said, child, began, group, watcher)
    }

    /// `child`, started as `said` says at `began`, leading `group`: its end
    /// waited for by a thread of its own where it has an ID, made by
    /// `watch`. Where none can be made, `child` and its group are ended at
    /// once and `child` reaped, so that nothing the driver started outlives
    /// the start that failed.
    ///
    /// # Errors
    ///
    /// [`Error::Start`], with why `watch` made no thread.
    fn watched(
        said: String,
        mut child: Child,
        began: Instant,
        group: Option<Pid>,
        watch: fn(Pid) -> Result<Watcher, std::io::Error>,
    ) -> Result<Self, Error> {
        let watcher = match group.map(|pid| (pid, watch(pid))) {
            None => None,
            Some((_, Ok(watcher))) => Some(watcher),
            Some((pid, Err(source))) => {
                // A group that is gone already has nothing left to end.
                let _ = kill_process_group(pid, Signal::KILL);
                // Its own failure, if any, says less than why it was ended.
                let _ = child.wait();
                return Err(Error::Start {
                    program: said,
                    source,
                });
            }
        };
        Ok(Self {
            said,
            group,
            child,
            began,
            watcher,
            time_of_end: None,
            reaped: false,
            asked: false,
            overran: None,
            processor: None,
        })
    }

    /// Its process's ID: its own until it is reaped.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Whether it has ended, learnt without reaping it (`waitid(2)` with
    /// `WNOWAIT`): until [`Started::waited`] reaps it, its ID is no other
    /// process's, and its group is still the one to signal.
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait with.
    pub fn ended(&mut self) -> Result<bool, std::io::Error> {
        self.ended_at().map(|end| end.is_some())
    }

    /// When it ended, where it has, learnt as [`Started::ended`] learns it:
    /// the time of its end, however late this look, never the look's own
    /// ([`Started::overran`]).
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait with.
    pub fn ended_at(&mut self) -> Result<Option<Instant>, std::io::Error> {
        if self.time_of_end.is_none() {
            let ended = match self.group {
                Some(pid) => waitid(
                    WaitId::Pid(pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
                )?
                .is_some(),
                // No ID a process has: the standard library's own wait.
                None => self.child.try_wait()?.is_some(),
            };
            if ended {
                self.time_of_end = Some(self.watched_end()?);
            }
        }
        Ok(self.time_of_end)
    }

    /// When it ended: the time its watcher took once the kernel woke it --
    /// waited for where it has not ended yet, and for no longer than the
    /// watcher's wait for a processor where it has -- or, for a program
    /// without an ID, now. A watcher that panicked passes its panic on.
    fn watched_end(&mut self) -> Result<Instant, std::io::Error> {
        match self.watcher.take() {
            Some(watcher) => watcher
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                .map_err(std::io::Error::from),
            None => Ok(Instant::now()),
        }
    }

    /// How it ended, waited for and reaped (`wait4(2)`): at once where
    /// [`Started::ended`] said it had. What it spent of the processor is
    /// [`Started::processor`] from then on.
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait with.
    pub fn waited(&mut self) -> Result<Exit, std::io::Error> {
        let exit = if let Some(pid) = self.group {
            // Its end's time, before it is reaped: the watcher's wait for it
            // ends with the end, never with a reaping.
            if self.time_of_end.is_none() {
                self.time_of_end = Some(self.watched_end()?);
            }
            let reaped = wait4(pid)?;
            self.processor = Some(reaped.processor.total());
            Exit::of(std::process::ExitStatus::from_raw(reaped.status))
        } else {
            // No ID a process has: the standard library's own wait, which
            // says nothing of the processor.
            let exit = self.child.wait().map(Exit::of)?;
            self.time_of_end.get_or_insert_with(Instant::now);
            exit
        };
        self.reaped = true;
        Ok(exit)
    }

    /// What waits for its end on a thread of the caller's: it returns once
    /// the program has ended, without reaping it (`waitid(2)` with
    /// `WNOWAIT`), so that [`Started::waited`] reaps it afterwards and its
    /// group is still its own to signal until then -- the event of its end,
    /// rather than a look at it now and then.
    pub fn end_waiter(&self) -> impl FnOnce() + Send + 'static {
        let group = self.group;
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
        let interrupted = Some(&atomos_syscall_process::Errno::INTR);
        move || {
            // Asked again where a signal interrupted the wait.
            let _ = group.and_then(|pid| {
                std::iter::repeat_with(|| waitid(WaitId::Pid(pid), options))
                    .find(|answer| answer.as_ref().err() != interrupted)
            });
        }
    }

    /// What it, and every descendant it waited for, spent of the
    /// processor, as the kernel counted it when the driver reaped it
    /// ([`atomos_syscall_process::process::ProcessorTime`]): none before
    /// [`Started::waited`]. Its work, never the clock's, which counts every
    /// wait for a processor on a loaded machine (CONTRIBUTING §5d rule 45).
    #[must_use]
    pub fn processor(&self) -> Option<Duration> {
        self.processor
    }

    /// Whether the driver asked it to end, or ended it, before it had: an
    /// end of the driver's, not of its own.
    #[must_use]
    pub fn asked(&self) -> bool {
        self.asked
    }

    /// Whether it ran past its deadline, `within` of its start: its group
    /// asked to end for it ([`Started::hold_to`]), or its end come later
    /// than that, by the time of the end, however late the look that
    /// learnt it ([`Started::ended`]) -- a close case, an end within its
    /// watcher's wait for a processor before the deadline, judged past it.
    /// One the driver asked to end before its deadline -- on a signal, or
    /// on another job's failure -- is left to that.
    #[must_use]
    pub fn overran(&self, within: Duration) -> bool {
        self.overran.is_some()
            || (!self.asked
                && self
                    .time_of_end
                    .is_some_and(|end| end.duration_since(self.began) > within))
    }

    /// When its group was asked to end as it ran past its deadline: none
    /// where it did not.
    #[must_use]
    pub fn overran_at(&self) -> Option<Instant> {
        self.overran
    }

    /// Held to its deadline, `within` of its start, without waiting for its
    /// end: once past it, its group is asked to end (`SIGTERM`), and ended
    /// (`SIGKILL`) a [`GRACE`] later where it has not ended by then. One
    /// that ended, or that the driver asked to end before its deadline --
    /// on a signal, or on another job's failure -- is left to that. Its
    /// supervisor calls it at every look; [`Started::overran`] says whether
    /// it ran past its deadline.
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait with.
    pub fn hold_to(&mut self, within: Duration) -> Result<(), std::io::Error> {
        match self.overran {
            None => {
                if self.due(within)? {
                    self.end();
                    self.overran = Some(Instant::now());
                }
            }
            Some(asked) => {
                if asked.elapsed() >= GRACE && !self.ended()? {
                    self.kill();
                }
            }
        }
        Ok(())
    }

    /// Whether [`Started::hold_to`] asks its group to end at this look:
    /// past its deadline, `within` of its start, it has not ended, and
    /// neither its deadline nor the driver asked it to end before. Its
    /// supervisor asks it first where it keeps what the program was doing
    /// before the first signal changes it ([`crate::stacks`]).
    ///
    /// # Errors
    ///
    /// What the kernel answered the wait with.
    pub fn due(&mut self, within: Duration) -> Result<bool, std::io::Error> {
        Ok(self.overran.is_none()
            && !self.asked
            && self.began.elapsed() >= within
            && !self.ended()?)
    }

    /// Its group asked to end, `SIGTERM` to every process in it.
    pub fn end(&mut self) {
        self.signal(Signal::TERM);
    }

    /// Its group ended at once, `SIGKILL` to every process in it.
    pub fn kill(&mut self) {
        self.signal(Signal::KILL);
    }

    fn signal(&mut self, signal: Signal) {
        if self.reaped {
            // Its ID may be another process's by now.
            return;
        }
        self.asked |= self.time_of_end.is_none();
        if let Some(group) = self.group {
            // A group that is gone already has nothing left to end.
            let _ = kill_process_group(group, signal);
        }
    }

    /// Waited for, to its end, held to its deadline `within` of its start
    /// ([`Started::hold_to`]), until this process notes a signal -- then its
    /// group is asked to end, and ended a [`RELAYED`] later -- or until
    /// `stop` is set -- then a [`GRACE`] later -- and said so.
    ///
    /// # Errors
    ///
    /// What the kernel answered a wait with.
    pub fn wait(
        &mut self,
        within: Duration,
        stop: Option<&AtomicBool>,
    ) -> Result<Waited, std::io::Error> {
        let mut pause = FIRST_LOOK;
        loop {
            if self.ended()? {
                if self.overran(within) {
                    // What it started may outlive it in its group: ended
                    // too, before it is reaped and its group's ID is free.
                    self.kill();
                    self.waited()?;
                    return Ok(Waited::Overran);
                }
                return self.waited().map(Waited::Exited);
            }
            if let Some(signal) = noted_signal() {
                self.stop_within(RELAYED)?;
                return Ok(Waited::Interrupted(signal.as_raw()));
            }
            if stop.is_some_and(|stop| stop.load(Ordering::SeqCst)) {
                self.stop()?;
                return Ok(Waited::Stopped);
            }
            self.hold_to(within)?;
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of the program's end, a noted signal and the deadline; the event \
                          would be the program's pidfd and a signal descriptor, waited on together \
                          until the deadline"
            )]
            std::thread::sleep(pause);
            pause = (pause * 2).min(LOOK);
        }
    }

    /// Waited for as [`Started::wait`] waits, until `within` or until
    /// `stop` is set: how it exited.
    ///
    /// # Errors
    ///
    /// What the kernel answered a wait with; that it ran past `within`, that
    /// the driver noted a signal, or that `stop` was set, and it was ended.
    pub fn finished(&mut self, within: Duration, stop: Option<&AtomicBool>) -> Result<Exit, Error> {
        let program = self.said.clone();
        match self
            .wait(within, stop)
            .map_err(Error::unwaited(program.clone()))?
        {
            Waited::Exited(exit) => Ok(exit),
            Waited::Overran => Err(Error::Overran { program, within }),
            Waited::Stopped => Err(Error::Stopped { program }),
            Waited::Interrupted(signal) => Err(Error::Interrupted { program, signal }),
        }
    }

    /// Its group asked to end, and ended a [`GRACE`] later where it has
    /// not; reaped.
    ///
    /// # Errors
    ///
    /// What the kernel answered a wait with.
    pub fn stop(&mut self) -> Result<Exit, std::io::Error> {
        self.stop_within(GRACE)
    }

    /// Its group asked to end, and ended `grace` later where it has not;
    /// reaped.
    fn stop_within(&mut self, grace: Duration) -> Result<Exit, std::io::Error> {
        self.end();
        let asked = Instant::now();
        loop {
            if self.ended()? {
                // What it started may outlive it in its group: ended too,
                // before it is reaped and its group's ID is free.
                self.kill();
                return self.waited();
            }
            if asked.elapsed() >= grace {
                self.kill();
                return self.waited();
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of the program's end within the grace; the event would be its \
                          pidfd, waited on until the grace is over"
            )]
            std::thread::sleep(LOOK);
        }
    }

    /// The program and its arguments, as a person would type them.
    #[must_use]
    pub fn said(&self) -> &str {
        &self.said
    }

    /// When it was asked to start: before it was, the moment its deadline
    /// and the time it ran are counted from.
    #[must_use]
    pub fn began(&self) -> Instant {
        self.began
    }

    /// How long it ran: to its end, once that is learnt
    /// ([`Started::ended`]), however late the look that learnt it; to now
    /// while it runs.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.time_of_end.map_or_else(
            || self.began.elapsed(),
            |end| end.duration_since(self.began),
        )
    }

    /// Its ID, which leads its group, until it is reaped: none where it is
    /// reaped already, or where the kernel named no ID a process has.
    #[must_use]
    pub fn id(&self) -> Option<Pid> {
        self.group.filter(|_| !self.reaped)
    }
}

/// What `path` holds from `offset` on, and where it ends: the new part of a
/// job's log, read as it grows.
///
/// # Errors
///
/// What the file system answered.
pub fn grown(path: &Path, offset: u64) -> Result<(Vec<u8>, u64), std::io::Error> {
    use std::io::Seek as _;
    let mut file = File::open(path)?;
    file.seek(std::io::SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    let read = file.read_to_end(&mut bytes)?;
    Ok((bytes, offset + read as u64))
}

#[cfg(test)]
impl Started {
    /// Waited for, blocked in the kernel, until it has ended, and left
    /// unreaped (`waitid(2)` with `WNOWAIT`): whatever looks at it next --
    /// a test's wait, or the run's supervisor -- looks only after its end,
    /// as on a machine where the look was off the processor.
    pub(crate) fn after_its_end(&self) {
        let pid = Pid::from_child(self.child.id()).expect("an ID");
        waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )
        .expect("waited");
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::time::{Duration, Instant};

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit};
    use atomos_syscall_process::process::{Pid, Signal, kill_process_group};
    use atomos_testkit::processes::{Followed, descendants, ended_within};
    use atomos_testkit::timeout::Timeout;

    use super::{
        Error, Exit, GRACE, Program, Started, Waited, file_system_named, fixed, fixed_descriptors,
        fixed_mask, grown, lying, of_the_runner, temporary,
    };

    /// Verifies: REQ-DEP-8. Technique: partition over how a program's run
    /// ended -- asked to end by the driver's signal or by its job's stop,
    /// against one that overran, or could not be started or waited for.
    /// Oracle: specification -- only an end that was asked for cancels its
    /// job; every other is the job's failure.
    #[test]
    fn only_a_program_asked_to_end_is_said_to_have_been_asked() {
        let program = || "cargo deny check bans".to_owned();
        assert!(
            Error::Interrupted {
                program: program(),
                signal: 15
            }
            .asked()
        );
        assert!(Error::Stopped { program: program() }.asked());
        for unasked in [
            Error::Overran {
                program: program(),
                within: GRACE,
            },
            Error::Start {
                program: program(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            },
            Error::Wait {
                program: program(),
                source: std::io::Error::from(std::io::ErrorKind::Interrupted),
            },
        ] {
            assert!(!unasked.asked(), "{}", atomos_error::said(&unasked));
        }
    }

    /// Verifies: REQ-CI-6101. Technique: partition (a program handed it,
    /// one not, one handed the caller's variables). Oracle: the
    /// coordinator's ruling of 2026-12-28 -- no program starts with the
    /// gate's record but the one the driver hands it: every other has it
    /// taken out of what it inherits, whatever the driver's own
    /// environment holds.
    #[test]
    fn the_gate_s_record_reaches_only_a_program_handed_it() {
        let record = crate::mutation::recorded::RECORD;
        assert!(
            Program::new("true")
                .command()
                .get_envs()
                .any(|(name, value)| name == record && value.is_none()),
            "taken out of what it inherits"
        );
        assert_eq!(Program::new("true").holds(record), None);
        assert_eq!(
            Program::new("true")
                .with_the_caller_s_variables()
                .holds(record),
            None
        );
        assert_eq!(
            Program::new("true")
                .env(record, "/gate/record")
                .holds(record),
            Some(std::ffi::OsString::from("/gate/record"))
        );
    }

    /// Verifies: REQ-CI-359. Technique: partition. Oracle: specification.
    #[test]
    fn a_program_runs_in_the_fixed_environment_and_says_what_it_says() {
        let said = Program::new("/bin/sh")
            .args([
                "-c",
                "printf '%s %s %s %s %s %s' \"$LC_ALL\" \"$TZ\" \"${LANG:-none}\" \
                 \"${CARGO_PKG_NAME:-none}\" \"${CARGO_CRATE_NAME:-none}\" \
                 \"${LD_LIBRARY_PATH:-none}\"; echo oops >&2; exit 3",
            ])
            .env("LANG", "de_DE.UTF-8")
            .env_remove("HOME")
            .output(Timeout::Start.duration())
            .expect("ran");
        assert_eq!(said.exit, Exit::Code(3));
        // The test runs under cargo, or the flakes stage, which set its
        // package's variables, as `cargo run` sets them for the driver, and
        // cargo its libraries' path: none reaches the program -- the path
        // is the runner's, whether the test's runner set it or not.
        assert_eq!(std::env::var("CARGO_PKG_NAME").as_deref(), Ok("atomos-ci"));
        assert!(of_the_runner(OsStr::new("LD_LIBRARY_PATH")));
        assert_eq!(
            String::from_utf8_lossy(&said.output),
            "C.UTF-8 UTC de_DE.UTF-8 none none none"
        );
        assert_eq!(said.errors, b"oops\n");
        assert_eq!(said.exit.status(), 3);
        assert!(!said.exit.success());
    }

    /// Verifies: REQ-DEP-10. Technique: equivalence partitioning over what
    /// the caller handed the program. Oracle: specification -- the
    /// variables rustup reads, as the program sees them.
    #[test]
    fn a_program_under_a_release_runs_under_it_alone_whatever_it_was_handed() {
        // Partition: a foreign toolchain and auto-install handed before,
        // as rustup hands the driver its own; none handed.
        for handed in [
            Program::new("/bin/sh")
                .env("RUSTUP_TOOLCHAIN", "foreign")
                .env("RUSTUP_AUTO_INSTALL", "1"),
            Program::new("/bin/sh").env_remove("RUSTUP_TOOLCHAIN"),
        ] {
            let said = handed
                .under_release("1.100.1")
                .args([
                    "-c",
                    "printf '%s %s' \"$RUSTUP_TOOLCHAIN\" \"$RUSTUP_AUTO_INSTALL\"",
                ])
                .output(Timeout::Start.duration())
                .expect("ran");
            assert_eq!(String::from_utf8_lossy(&said.output), "1.100.1 0");
        }
    }

    #[test]
    fn a_program_saying_to_the_caller_runs_in_a_group_of_its_own_to_its_deadline() {
        // Technique: example, a program that ends with a code of its own
        // and one that outlives its deadline. Oracle: the method's
        // definition -- it leads a group of its own, its exit is as it
        // ended, and past its deadline it is ended and named.
        let ended = Program::new("/bin/sh")
            .args(["-c", "exit 3"])
            .start_saying_to_the_caller()
            .expect("started")
            .finished(Timeout::Start.duration(), None)
            .expect("ended");
        assert_eq!(ended, Exit::Code(3));
        let mut sleeping = Program::new("/bin/sh")
            .args(["-c", "exec sleep 600"])
            .start_saying_to_the_caller()
            .expect("started");
        let pid = sleeping.pid();
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("its stat");
        let after = &stat[stat.rfind(')').expect("its name's end") + 1..];
        let group: u32 = after
            .split_whitespace()
            .nth(2)
            .and_then(|group| group.parse().ok())
            .expect("its group");
        assert_eq!(group, pid, "{stat}");
        let overran = sleeping.finished(Duration::ZERO, None);
        assert!(matches!(overran, Err(Error::Overran { .. })), "{overran:?}");
    }

    #[test]
    fn a_program_is_handed_its_input() {
        let said = Program::new("/bin/sh")
            .args(["-c", "tr a-z A-Z"])
            .input("loud\n".repeat(100_000))
            .output(Timeout::Start.duration())
            .expect("ran");
        assert_eq!(said.output.len(), 500_000);
        assert!(said.output.starts_with(b"LOUD\n"));
    }

    // Requirement: a program reads a file named as its input as its own,
    // whether it is started or run to its end, and one that cannot be
    // opened is a start that failed. Technique: example, both ways of
    // running, and error guessing (a file that is not there). Oracle: a
    // shell's `<`, under which `wc -c` says the file's bytes.
    #[test]
    fn a_program_reads_a_file_named_as_its_input() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let input = directory.path().join("input");
        std::fs::write(&input, "seven\n".repeat(1000)).expect("written");
        let counting = Program::new("/bin/sh")
            .args(["-c", "wc -c"])
            .input_file(&input);
        let said = counting.output(Timeout::Start.duration()).expect("ran");
        assert_eq!(String::from_utf8_lossy(&said.output).trim(), "6000");
        let log_path = directory.path().join("log");
        let log = std::fs::File::create(&log_path).expect("made");
        let mut started = counting.start(&log, None).expect("started");
        assert_eq!(
            started
                .finished(Timeout::Start.duration(), None)
                .expect("ended"),
            Exit::Code(0)
        );
        assert_eq!(
            std::fs::read_to_string(&log_path).expect("read").trim(),
            "6000"
        );
        let absent = Program::new("/bin/sh").input_file(directory.path().join("absent"));
        for refused in [
            absent.output(Timeout::Start.duration()).err(),
            absent.start(&log, None).err(),
        ] {
            assert!(
                matches!(
                    refused,
                    Some(Error::Start { ref source, .. })
                        if source.kind() == std::io::ErrorKind::NotFound
                ),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_program_started_into_a_log_is_handed_its_input_and_one_that_reads_none_ends() {
        // Technique: example, a program that reads its input and one that
        // reads nothing of a larger input than a pipe holds. Oracle:
        // `Program::start`'s contract -- standard input closed after what
        // `input` gave -- and the wait's: a program that does not read is
        // not held by its writer.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("log");
        let log = std::fs::File::create(&path).expect("made");
        let mut started = Program::new("/bin/sh")
            .args(["-c", "read line; echo \"read: $line\""])
            .input("a passphrase\nmore\n")
            .start(&log, None)
            .expect("started");
        assert_eq!(
            started
                .finished(Timeout::Start.duration(), None)
                .expect("ended"),
            Exit::Code(0)
        );
        let mut deaf = Program::new("/bin/true")
            .input("x".repeat(1 << 20))
            .start(&log, None)
            .expect("started");
        assert_eq!(
            deaf.finished(Timeout::Start.duration(), None)
                .expect("ended"),
            Exit::Code(0)
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("its log"),
            "read: a passphrase\n"
        );
    }

    /// Verifies: REQ-CI-6118. Technique: equivalence partitioning -- a
    /// program that ends in time with a status, one that hangs, one that
    /// cannot start. Oracle: specification -- its exit; ended at its
    /// deadline, said so, with nothing of its group left; its start's
    /// error.
    #[test]
    fn a_program_run_in_place_is_held_to_its_deadline() {
        assert_eq!(
            Program::new("/bin/sh")
                .args(["-c", "exit 3"])
                .run_in_place_within(Timeout::Start.duration())
                .map(Exit::status)
                .map_err(|error| atomos_error::said(&error)),
            Ok(3)
        );
        // The program and one it started, whose number it leaves behind.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let left = directory.path().join("left");
        let hang = format!(
            "sleep {0} & echo $! > {1}; sleep {0}",
            Timeout::Answer.duration().as_secs(),
            left.display()
        );
        let started = std::time::Instant::now();
        let error = Program::new("/bin/sh")
            .args(["-c", &hang])
            .run_in_place_within(Duration::from_millis(300))
            .expect_err("held to its deadline");
        assert_eq!(
            error.to_string(),
            format!("/bin/sh -c {hang} ran past its deadline of 0 s and was ended")
        );
        assert!(started.elapsed() < super::GRACE, "{:?}", started.elapsed());
        // Nothing of its group runs on: the one it started has ended too,
        // long before its own sleep would end it.
        let pid: u32 = std::fs::read_to_string(&left)
            .expect("its number")
            .trim()
            .parse()
            .expect("a number");
        assert_eq!(
            atomos_testkit::processes::ended_within(pid, super::GRACE),
            Ok(true),
            "the program it started runs on"
        );
        assert!(matches!(
            Program::new("/nowhere/atomos-no-program")
                .run_in_place_within(Timeout::Start.duration()),
            Err(Error::Start { .. })
        ));
    }

    #[test]
    fn a_program_past_its_deadline_is_ended_with_its_group() {
        // It sleeps as long as a test waits for an answer at the most: a
        // wait that held no deadline ends there, and the test fails at
        // once, saying so, and leaves nothing running.
        let hang = format!(
            "sleep {0} & sleep {0}",
            Timeout::Answer.duration().as_secs()
        );
        let started = std::time::Instant::now();
        let error = match Program::new("/bin/sh")
            .args(["-c", &hang])
            .output(Duration::from_millis(300))
        {
            Ok(said) => panic!(
                "it was not ended at its deadline: it ran to its own end, {:?}, after {:?}",
                said.exit,
                started.elapsed()
            ),
            Err(error) => error,
        };
        assert!(
            matches!(error, Error::Overran { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            format!("/bin/sh -c {hang} ran past its deadline of 0 s and was ended")
        );
        assert!(
            started.elapsed() < super::GRACE,
            "ended at once, not after the grace"
        );
    }

    /// A pipe whose write end is a file a program's output can be written
    /// to: what it says is read from the other end, as it says it, and the
    /// read ends once every writer has ended.
    fn piped() -> (std::io::BufReader<std::io::PipeReader>, std::fs::File) {
        let (reading, writing) = std::io::pipe().expect("a pipe");
        (
            std::io::BufReader::new(reading),
            std::fs::File::from(std::os::fd::OwnedFd::from(writing)),
        )
    }

    #[test]
    fn a_program_deaf_to_the_end_is_ended_after_the_grace() {
        use std::io::BufRead as _;
        let (mut said, log) = piped();
        let mut started = Program::new("/bin/sh")
            .args(["-c", "trap '' TERM; echo ready; sleep 600"])
            .start(&log, None)
            .expect("started");
        drop(log);
        // Deaf from the line it says once its trap is set.
        let mut line = String::new();
        said.read_line(&mut line).expect("read");
        assert_eq!(line, "ready\n");
        assert!(!started.ended().expect("looked"));
        assert!(!started.asked());
        let exit = started.stop().expect("stopped");
        assert!(started.asked(), "ended by the driver, before its own end");
        assert_eq!(exit, Exit::Signal(9));
        assert_eq!(exit.status(), 137);
        assert!(started.elapsed() >= super::GRACE);
        assert!(started.said().starts_with("/bin/sh -c trap"));
    }

    /// `script` started by `/bin/sh` with its output in a log of the
    /// test's own, once it said `ready`: the program, and the log's
    /// directory, removed when it is dropped. The log is read as it grows,
    /// each growth once, as the one watch of the file system tells a write.
    fn ready(script: &str) -> (Started, tempfile::TempDir) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("log");
        let log = std::fs::File::create(&path).expect("made");
        let started = Program::new("/bin/sh")
            .args(["-c", script])
            .start(&log, None)
            .expect("started");
        let mut said = Vec::new();
        let mut offset = 0;
        let told =
            atomos_testkit::watched::until(directory.path(), Timeout::Start.duration(), || {
                let (grown, end) = grown(&path, offset).expect("read");
                offset = end;
                said.extend(grown);
                String::from_utf8_lossy(&said).contains("ready")
            });
        assert!(
            told,
            "it never said it was ready within Timeout::Start; it said {:?}",
            String::from_utf8_lossy(&said)
        );
        (started, directory)
    }

    /// Whether `started` ended within `within`, unreaped: its pidfd
    /// readable (`atomos_testkit::processes::ended_within`).
    fn ended_in(started: &Started, within: Duration) -> bool {
        ended_within(started.pid(), within).expect("its end waited for")
    }

    /// `started` held to a deadline gone by until it ended, its end waited
    /// for on its pidfd: until the hold has more to do -- a [`GRACE`] after
    /// its group was asked to end, when it ends it -- only its end changes
    /// anything. How long that took at the most is a category's.
    fn held_to_its_end(started: &mut Started, within: Timeout) {
        let bound = Instant::now() + within.duration();
        loop {
            started.hold_to(Duration::ZERO).expect("held");
            let due = started
                .overran
                .map(|asked| asked + GRACE)
                .filter(|due| *due > Instant::now())
                .map_or(bound, |due| due.min(bound));
            if ended_in(started, due.saturating_duration_since(Instant::now())) {
                break;
            }
            assert!(Instant::now() < bound, "it never ended within {within:?}");
        }
        assert!(started.ended().expect("looked"));
    }

    /// Whether a process of `group` is left, zombies included: `kill(2)`
    /// with no signal to the group, which only the group's own processes
    /// answer -- never a look at the machine's.
    fn left_in(group: Pid) -> bool {
        kill_process_group(group, Signal::from_raw(0)) != Err(Errno::SRCH)
    }

    // Requirement: decision 0200, "a deadline after which the group is
    // sent TERM". Technique: state transition (before its deadline, left
    // alone; past it, asked to end, once). Oracle: the decision's text,
    // and its end by SIGTERM rather than SIGKILL.
    #[test]
    fn a_program_is_left_alone_before_its_deadline_and_asked_to_end_past_it() {
        let (mut started, _directory) = ready("echo ready; exec sleep 600");
        // Long past what the start took, however loaded the machine.
        started.hold_to(Timeout::Build.duration()).expect("held");
        assert!(!started.asked());
        assert!(!started.overran(Timeout::Build.duration()));
        assert!(started.elapsed() < Timeout::Build.duration(), "it runs");
        assert!(!started.due(Timeout::Build.duration()).expect("asked"));
        // Due past its deadline, and no longer once asked to end.
        assert!(started.due(Duration::ZERO).expect("asked"));
        started.hold_to(Duration::ZERO).expect("held");
        assert!(started.asked());
        assert!(started.overran(Duration::ZERO));
        assert!(!started.due(Duration::ZERO).expect("asked"));
        held_to_its_end(&mut started, Timeout::Answer);
        assert_eq!(started.waited().expect("reaped"), Exit::Signal(15));
    }

    // Requirement: a job's processor time is what it and what it waited for
    // spent of the processor, kept once it is reaped (CONTRIBUTING §5d rule
    // 45, decision 0279 section 4). Technique: state transition (running,
    // reaped) and partition (work, a wait). Oracle: getrusage(2)'s
    // definition -- a wait spends nothing of the processor.
    #[test]
    fn a_program_s_processor_time_is_known_once_it_is_reaped() {
        // The work is a child's the program waits for: counted as its own
        // (wait4(2): every descendant it waited for).
        let (mut working, _directory) = ready(
            "echo ready; /bin/sh -c 'i=0; while [ $i -lt 400000 ]; do i=$((i + 1)); done'; exit 0",
        );
        assert_eq!(working.processor(), None, "not before it is reaped");
        assert_eq!(
            working
                .wait(Timeout::Build.duration(), None)
                .expect("waited"),
            Waited::Exited(Exit::Code(0))
        );
        let spent = working.processor().expect("reaped");
        assert!(spent >= Duration::from_millis(100), "{spent:?}");
        let (mut waiting, _directory) = ready("echo ready; exec sleep 1");
        assert_eq!(
            waiting
                .wait(Timeout::Answer.duration(), None)
                .expect("waited"),
            Waited::Exited(Exit::Code(0))
        );
        let spent = waiting.processor().expect("reaped");
        assert!(spent < Duration::from_millis(100), "{spent:?}");
    }

    // Verifies: REQ-CI-785. A program that ended by its deadline is not
    // signalled, nor said to have overrun, however late the look that
    // learnt its end: it is judged by the time of its end. Technique: state transition (ended and unreaped, then
    // reaped, each look at or past the deadline) and boundary value (a
    // deadline at its end, and one half as long). Oracle: its own status,
    // and the time of its end as its watcher took it.
    #[test]
    fn a_program_that_ended_in_time_is_not_held_past_its_deadline() {
        let (mut started, _directory) = ready("echo ready; exit 5");
        assert!(
            ended_in(&started, Timeout::Answer.duration()),
            "it never ended within Timeout::Answer"
        );
        assert!(started.ended().expect("looked"));
        // The deadline it met to the nanosecond, gone by before this look;
        // and one before its end, which it ran past.
        let ended_at = started.time_of_end.expect("its end's time");
        assert!(ended_at <= Instant::now(), "never later than the look");
        let within = ended_at.duration_since(started.began);
        started.hold_to(within).expect("held");
        assert!(!started.asked());
        assert!(!started.overran(within));
        assert!(started.overran(within / 2));
        assert_eq!(
            started.wait(within, None).expect("waited"),
            Waited::Exited(Exit::Code(5))
        );
        started.hold_to(within).expect("held");
        assert!(!started.overran(within));
        assert_eq!(
            started.ended_at().expect("looked"),
            Some(ended_at),
            "learnt once"
        );
        assert_eq!(started.elapsed(), within, "it ran to its end");
    }

    /// Verifies: REQ-CI-785 (decision 0200, a program held to a deadline):
    /// a program that ended later than its deadline ran past it, however
    /// late the wait looks.
    /// Technique: state transition, the order forced -- the program ends
    /// past its deadline, and the wait's first look comes only after its
    /// end, as on a machine where the wait was off the processor. Oracle:
    /// the program's own sleep, twice as long as the deadline it is to run
    /// past, which ends it no sooner; and a deadline of zero, which no
    /// program meets.
    #[test]
    fn a_program_that_ended_past_its_deadline_overran_however_late_the_look() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = std::fs::File::create(directory.path().join("log")).expect("made");
        let past = Duration::from_millis(300);
        for (program, within, sleep) in [
            (
                Program::new("/bin/sleep").arg((past * 2).as_secs_f64().to_string()),
                past,
                past * 2,
            ),
            (Program::new("/bin/true"), Duration::ZERO, Duration::ZERO),
        ] {
            let mut started = program.start(&log, None).expect("started");
            started.after_its_end();
            assert_eq!(
                started.wait(within, None).expect("waited"),
                Waited::Overran,
                "{}",
                started.said()
            );
            // Its end's time is its own: past the deadline, and never
            // sooner than its sleep ended.
            let ran = started
                .time_of_end
                .expect("its end's time")
                .duration_since(started.began);
            assert!(ran > within && ran >= sleep, "{}: {ran:?}", started.said());
        }
    }

    /// Requirement: decision 0200, the CI says why a wait failed and never
    /// makes up an answer: a watcher that panicked passes its panic on to
    /// whatever learns the program's end, never a time of its own; the
    /// program is still reaped. Technique: error guessing, the watcher
    /// replaced by one that panics. Oracle: the panic's own message, caught
    /// where the end is learnt, and the program's own status.
    #[test]
    fn a_watcher_s_panic_reaches_whatever_learns_the_end() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = std::fs::File::create(directory.path().join("log")).expect("made");
        let mut started = Program::new("/bin/true")
            .start(&log, None)
            .expect("started");
        started.after_its_end();
        started.watcher = Some(std::thread::spawn(|| -> Result<Instant, Errno> {
            panic!("the watcher's own")
        }));
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| started.ended()))
            .expect_err("passed on");
        assert_eq!(caught.downcast_ref::<&str>(), Some(&"the watcher's own"));
        assert_eq!(started.waited().expect("reaped"), Exit::Code(0));
    }

    /// Verifies: REQ-CI-12 (decision 0200): no program outlives the value
    /// that holds it: where no thread can be made to watch a started
    /// program's end -- the machine's processes and threads all taken --
    /// the program and its group are ended and the program reaped, and the
    /// start fails saying why. Technique: fault injection, a watcher that
    /// cannot be made. Oracle: the group, which only its own processes
    /// answer, holds nothing, and its leader's `/proc` entry is gone.
    #[test]
    fn a_program_whose_end_no_thread_can_watch_is_ended_and_reaped() {
        use std::os::unix::process::CommandExt as _;

        let child = Program::new("/bin/sleep")
            .arg("600")
            .command()
            .process_group(0)
            .spawn()
            .expect("started");
        let pid = child.id();
        let group = Pid::from_child(pid).expect("an ID");
        let error = Started::watched(
            "sleep 600".to_owned(),
            child,
            Instant::now(),
            Some(group),
            |_| Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
        )
        .expect_err("no thread to watch it");
        assert!(
            matches!(
                &error,
                Error::Start { program, source }
                    if program == "sleep 600" && source.kind() == std::io::ErrorKind::WouldBlock
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert!(!left_in(group), "its group was ended");
        assert_eq!(state(pid), '-', "reaped");
    }

    // Requirement: decision 0200, "who ended a job decides its outcome":
    // one the driver asked to end before its deadline -- on a signal, on
    // another job's failure -- is the driver's, not an overrun. Technique:
    // state transition. Oracle: the decision's text.
    #[test]
    fn a_program_asked_to_end_before_its_deadline_is_left_to_that() {
        let (mut started, _directory) = ready("echo ready; exec sleep 600");
        started.end();
        started.hold_to(Duration::ZERO).expect("held");
        assert!(!started.overran(Duration::ZERO));
        assert_eq!(started.stop().expect("stopped"), Exit::Signal(15));
        // Its end past the deadline is the driver's doing, not an overrun.
        assert!(started.time_of_end.is_some());
        assert!(!started.overran(Duration::ZERO));
    }

    // Requirement: decision 0200, "and, ten seconds later, KILL".
    // Technique: state transition (deaf to SIGTERM: held through the grace,
    // then killed). Oracle: its end by SIGKILL, no sooner than the grace
    // after the SIGTERM.
    #[test]
    fn a_program_deaf_to_its_deadline_is_killed_a_grace_later() {
        let (mut started, _directory) =
            ready("trap '' TERM; echo ready; while :; do sleep 0.05; done");
        let asked = Instant::now();
        started.hold_to(Duration::ZERO).expect("held");
        assert!(started.overran(Duration::ZERO));
        held_to_its_end(&mut started, Timeout::Answer);
        assert!(asked.elapsed() >= GRACE, "killed before the grace was out");
        assert_eq!(started.waited().expect("reaped"), Exit::Signal(9));
        assert!(started.overran(Duration::ZERO));
    }

    // Requirement: decision 0200, a job "and everything it starts is ended
    // as one". Technique: state transition (the leader ends at SIGTERM, a
    // child deaf to it is left in its group). Oracle: the job's group,
    // which only its own processes answer, holds the child once the leader
    // ended; once the wait for it ended, each member's pidfd, opened while
    // the group was held, says it ended.
    #[test]
    fn a_child_that_outlives_its_leader_past_its_deadline_is_ended_with_its_group() {
        let (mut started, _directory) = ready("(trap '' TERM; echo ready; exec sleep 600) & wait");
        let group = started.group.expect("a group of its own");
        // Each member besides the leader taken while the group is held: the
        // deaf child, which said it was ready and starts nothing, its
        // leader's one descendant -- followed by its pidfd once its leader's
        // end gives it to another parent, which reaps it.
        let members: Vec<Followed> = descendants(started.pid())
            .into_iter()
            .map(|member| Followed::of(member).expect("a member followed"))
            .collect();
        assert_eq!(members.len(), 1, "the deaf child alone");
        started.hold_to(Duration::ZERO).expect("held");
        assert!(started.overran(Duration::ZERO));
        assert!(
            ended_in(&started, Timeout::Answer.duration()),
            "the leader never ended within Timeout::Answer"
        );
        assert!(started.ended().expect("looked"));
        assert!(left_in(group), "the deaf child outlived its leader");
        assert_eq!(
            started.wait(Duration::ZERO, None).expect("waited"),
            Waited::Overran
        );
        // Each member's end on the pidfd opened while it lived, whatever
        // reaped it and took its ID since.
        let bound = Instant::now() + Timeout::Answer.duration();
        for member in &members {
            assert!(
                member
                    .ended_within(bound.saturating_duration_since(Instant::now()))
                    .expect("its end waited for"),
                "the deaf child lived on past Timeout::Answer"
            );
        }
    }

    /// The name the test of the caller's variables runs under.
    const HANDED: &str =
        "process::tests::a_program_is_handed_of_the_caller_s_variables_only_the_inputs_by_default";

    /// The names of the project's own variables `program` finds set, in
    /// order.
    fn project_s_own(program: &Program) -> Vec<String> {
        let said = program.output(Timeout::Start.duration()).expect("env ran");
        let mut names: Vec<String> = String::from_utf8_lossy(&said.output)
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name.to_owned()))
            .filter(|name| name.starts_with("ATOMOS_"))
            .collect();
        names.sort();
        names
    }

    /// Verifies: REQ-CI-601. Technique: partition (a program as every
    /// starter starts one, one of the driver's own that reads the caller's
    /// variables whole, a variable the driver sets itself). Oracle:
    /// specification (`crate::inputs`: a writer's mode reaches no program
    /// by default).
    #[test]
    fn a_program_is_handed_of_the_caller_s_variables_only_the_inputs_by_default() {
        if std::env::var_os("ATOMOS_CI_HANDED_CHILD").is_some() {
            assert_eq!(
                project_s_own(&Program::new("/usr/bin/env")),
                ["ATOMOS_PROPTEST_CASES"]
            );
            assert_eq!(
                project_s_own(&Program::new("/usr/bin/env").env("ATOMOS_BLESS", "1")),
                ["ATOMOS_BLESS", "ATOMOS_PROPTEST_CASES"]
            );
            assert_eq!(
                project_s_own(&Program::new("/usr/bin/env").with_the_caller_s_variables()),
                [
                    "ATOMOS_BLESS",
                    "ATOMOS_CI_HANDED_CHILD",
                    "ATOMOS_COVERAGE_GAPS",
                    "ATOMOS_PROPTEST_CASES"
                ]
            );
            return;
        }
        // The test again, in a process whose caller set two writers' modes
        // and an input, and nothing else of the project's.
        let program = std::env::current_exe().expect("the test's own program");
        let mut child = atomos_testkit::run::cleared(program);
        child
            .args(["--exact", HANDED, "--test-threads", "1"])
            .env("ATOMOS_CI_HANDED_CHILD", "1")
            .env("ATOMOS_BLESS", "")
            .env("ATOMOS_COVERAGE_GAPS", "write")
            .env("ATOMOS_PROPTEST_CASES", "16");
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            child.env("LLVM_PROFILE_FILE", profile);
        }
        // What the child says is the test's to read, never this program's
        // streams': a job's log holds those whole.
        let said = child.output().expect("run");
        assert!(
            said.status.success(),
            "{:?}: {}{}",
            said.status,
            String::from_utf8_lossy(&said.stdout),
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// Verifies: REQ-CI-6186. Requirement: a program whose file for what it
    /// says could not be made is said as one that could not be started,
    /// with why (`crate::sysroot::held`). Technique: error guessing, a full
    /// file system. Oracle: the error's kind and its words.
    #[test]
    fn a_program_whose_log_could_not_be_made_is_said_unstarted() {
        let error = Error::unstarted("cargo run --quiet".to_owned())(std::io::Error::from(
            std::io::ErrorKind::StorageFull,
        ));
        let said = atomos_error::said(&error);
        assert!(matches!(error, Error::Start { .. }), "{said}");
        assert!(
            said.starts_with("cargo run --quiet could not be started: "),
            "{said}"
        );
    }

    /// The name this module's tests run under.
    const WAITED: &str = "process::tests::a_wait_the_kernel_refuses_is_said";

    #[test]
    fn a_wait_the_kernel_refuses_is_said() {
        if std::env::var_os("ATOMOS_CI_UNWAITED").is_some() {
            // Here SIGCHLD is ignored: the kernel takes every child's status
            // itself, and a wait for one is refused.
            let error = Program::new("/bin/true")
                .output(Timeout::Start.duration())
                .expect_err("no status to wait for");
            assert!(
                matches!(error, Error::Wait { .. }),
                "{}",
                atomos_error::said(&error)
            );
            let error = Program::new("/bin/true")
                .run_in_place()
                .expect_err("no status to wait for");
            let said = atomos_error::said(&error);
            assert!(
                said.starts_with("/bin/true could not be waited for"),
                "{said}"
            );
            return;
        }
        // The test again, in a process that ignores SIGCHLD -- a disposition
        // a program inherits through exec, which coreutils' env sets.
        let program = std::env::current_exe().expect("the test's own program");
        let said = atomos_testkit::run::command("/usr/bin/env")
            .arg("--ignore-signal=CHLD")
            .arg(program)
            .args(["--exact", WAITED, "--test-threads", "1"])
            .env("ATOMOS_CI_UNWAITED", "1")
            .output()
            .expect("run");
        assert!(
            said.status.success(),
            "{:?}: {}{}",
            said.status,
            String::from_utf8_lossy(&said.stdout),
            String::from_utf8_lossy(&said.stderr)
        );
    }

    #[test]
    fn a_started_program_is_waited_for_and_one_without_a_group_is_signalled_nothing() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = std::fs::File::create(directory.path().join("log")).expect("made");
        let mut started = Program::new("/bin/sh")
            .args(["-c", "exit 4"])
            .start(&log, None)
            .expect("started");
        assert_eq!(started.waited().expect("waited"), Exit::Code(4));
        // Reaped, its ID may be another's: no signal is sent, nor is it
        // said to have been asked to end.
        started.end();
        started.kill();
        assert!(!started.asked());
        let child = atomos_testkit::run::command("/bin/sh")
            .args(["-c", "sleep 1"])
            .spawn()
            .expect("started");
        let mut alone = Started::watched(
            "sleep".to_owned(),
            child,
            Instant::now(),
            None,
            super::watcher,
        )
        .expect("nothing to watch");
        alone.end();
        alone.kill();
        // Without an ID, its end is the standard library's own wait's: once
        // that has waited for it, it says it ended.
        alone.child.wait().expect("ended");
        assert!(alone.ended().expect("looked"));
        assert_eq!(
            alone.waited().expect("waited"),
            Exit::Code(0),
            "nothing reached it"
        );
        // The standard library's wait says nothing of the processor.
        assert_eq!(alone.processor(), None);
    }

    /// The state `/proc/<pid>/stat` says `pid` is in, `'-'` where it is
    /// gone.
    fn state(pid: u32) -> char {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or('-', |stat| {
            atomos_syscall_process::proc_pid::stat_field(&stat, 3)
                .and_then(|state| state.chars().next())
                .unwrap_or('?')
        })
    }

    #[test]
    fn an_ended_leader_is_left_unreaped_until_its_group_is_signalled() {
        use std::io::{BufRead as _, Read as _};
        let (mut said, log) = piped();
        // The leader ends at once, and leaves a sleep behind in its group,
        // which holds the pipe's write end for as long as it lives.
        let mut started = Program::new("/bin/sh")
            .args(["-c", "sleep 600 & echo $!"])
            .start(&log, None)
            .expect("started");
        drop(log);
        let leader = started.child.id();
        // Its end waited for as the driver learns it, without reaping it.
        let pid = super::Pid::from_child(leader).expect("an ID");
        super::waitid(
            super::WaitId::Pid(pid),
            super::WaitIdOptions::EXITED | super::WaitIdOptions::NOWAIT,
        )
        .expect("waited");
        assert!(started.ended().expect("looked"));
        // Ended and not reaped: a zombie, its ID -- its group's -- no
        // other process's while the group is signalled.
        assert_eq!(state(leader), 'Z');
        assert!(started.ended().expect("looked again"), "it stays ended");
        let mut line = String::new();
        said.read_line(&mut line).expect("read");
        assert!(
            line.trim().parse::<u32>().is_ok(),
            "the sleep's ID: {line:?}"
        );
        started.kill();
        assert!(!started.asked(), "it had ended of its own");
        assert_eq!(started.waited().expect("reaped"), Exit::Code(0));
        assert_eq!(state(leader), '-', "reaped");
        // The sleep ended with its group: the last writer of the pipe gone,
        // its reader comes to the end.
        let (ending, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = ending.send(said.read_to_end(&mut Vec::new()));
        });
        assert_eq!(
            ended
                .recv_timeout(Timeout::Answer.duration())
                .expect("the sleep lived on")
                .expect("read"),
            0,
            "nothing more said"
        );
    }

    #[test]
    fn the_run_s_mask_is_022() {
        fixed_mask();
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("made");
        std::fs::write(&path, "").expect("written");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path).expect("read").permissions(),
        );
        assert_eq!(mode & 0o777, 0o644);
    }

    /// Technique: decision table -- the hard limit none, above 1024, at it
    /// and below it, under a soft limit above and below. Oracle: the rule
    /// `DESCRIPTORS` states -- systemd's default soft limit, the hard one
    /// where it is lower, the hard one never changed.
    #[test]
    fn the_run_s_soft_limit_of_descriptors_is_1024_or_the_hard_one_below_it() {
        for (current, maximum, soft) in [
            (Some(524_288), None, 1024),
            (None, None, 1024),
            (Some(524_288), Some(524_288), 1024),
            (Some(64), Some(524_288), 1024),
            (Some(1024), Some(1024), 1024),
            (Some(512), Some(512), 512),
            (Some(64), Some(512), 512),
        ] {
            let limit = Rlimit { current, maximum };
            assert_eq!(
                fixed(limit),
                Rlimit {
                    current: Some(soft),
                    maximum
                },
                "{limit:?}"
            );
        }
        let before = getrlimit(Resource::Nofile).expect("read");
        fixed_descriptors();
        assert_eq!(getrlimit(Resource::Nofile), Ok(fixed(before)));
    }

    #[test]
    fn a_job_s_log_is_read_as_it_grows() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("log");
        let log = std::fs::File::create(&path).expect("made");
        let jobserver_place = tempfile::tempdir().expect("a directory of the test's own");
        let jobserver =
            atomos_syscall_process::jobserver::Server::new_in(jobserver_place.path(), 2)
                .expect("a jobserver");
        let mut started = Program::new("/bin/sh")
            .args([
                "-c",
                "echo one; echo \"$CARGO_MAKEFLAGS\" | grep -q jobserver && echo tokens >&2",
            ])
            .current_dir(directory.path())
            .start(&log, Some(&jobserver))
            .expect("started");
        assert_eq!(
            started
                .wait(Timeout::Answer.duration(), None)
                .expect("waited"),
            Waited::Exited(Exit::Code(0))
        );
        let (bytes, end) = grown(&path, 0).expect("read");
        assert_eq!(bytes, b"one\ntokens\n");
        assert_eq!(grown(&path, 4).expect("read"), (b"tokens\n".to_vec(), end));
    }

    #[test]
    fn a_program_that_is_not_there_is_said_with_why() {
        let error = Program::new("/nonexistent/program")
            .output(Timeout::Answer.duration())
            .expect_err("not there");
        assert_eq!(
            atomos_error::said(&error),
            "/nonexistent/program could not be started: No such file or directory (os error 2)"
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = std::fs::File::create(directory.path().join("log")).expect("made");
        assert!(matches!(
            Program::new("/nonexistent/program").start(&log, None),
            Err(Error::Start { .. })
        ));
        assert!(matches!(
            Program::new("/nonexistent/program").run_in_place(),
            Err(Error::Start { .. })
        ));
        assert!(matches!(
            Program::new("/nonexistent/program").start_leading_a_group(),
            Err(Error::Start { .. })
        ));
        assert_eq!(
            Program::new("/bin/true").run_in_place().expect("ran"),
            Exit::Code(0)
        );
    }

    /// Verifies: REQ-CI-12. Technique: state transition, the flag set before
    /// and while the program runs. Oracle: specification (decision 0200, no job
    /// outlives the run) -- the program's group is ended within the grace, and
    /// said so.
    #[test]
    fn a_program_of_a_job_asked_to_end_is_ended_with_its_group() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let running = directory.path().join("running");
        atomos_testkit::told::pipe(&running);
        let stop = Arc::new(AtomicBool::new(false));
        let raised = Arc::clone(&stop);
        let started = std::time::Instant::now();
        // The stop raised once the program said it runs, its child
        // started beside it.
        let raising = std::thread::spawn({
            let running = running.clone();
            move || {
                let said =
                    atomos_testkit::told::told("its word that it runs", &running, Timeout::Start);
                raised.store(true, Ordering::SeqCst);
                said
            }
        });
        let script = "sleep 600 & echo running > \"$1\"; sleep 600";
        let error = Program::new("/bin/sh")
            .args(["-c", script, "sh"])
            .arg(&running)
            .until(Arc::clone(&stop))
            .output(Timeout::Start.duration())
            .expect_err("stopped");
        assert_eq!(
            raising
                .join()
                .expect("the program said it runs, and the stop was raised"),
            "running\n"
        );
        assert_eq!(
            error.to_string(),
            format!(
                "/bin/sh -c {script} sh {} was ended, as the job that started it was asked to end",
                running.display()
            )
        );
        assert!(started.elapsed() < Timeout::Start.duration());
        // A flag that is never set changes nothing.
        let said = Program::new("/bin/sh")
            .args(["-c", "echo done"])
            .until(Arc::new(AtomicBool::new(false)))
            .output(Timeout::Start.duration())
            .expect("ran");
        assert_eq!(said.output, b"done\n");
    }

    #[test]
    fn a_signal_is_said_as_a_shell_says_it() {
        assert_eq!(Exit::Signal(15).status(), 143);
        assert!(Exit::Code(0).success());
    }

    /// Oracle: linux/magic.h -- `TMPFS_MAGIC` 0x01021994, `XFS_SUPER_MAGIC`
    /// 0x58465342 -- and OpenZFS's `ZFS_SUPER_MAGIC` 0x2fc12fc1.
    #[test]
    fn the_run_names_the_file_system_its_temporary_files_lie_on() {
        assert_eq!(file_system_named(0x0102_1994), "tmpfs");
        assert_eq!(file_system_named(0x5846_5342), "xfs");
        assert_eq!(file_system_named(0x2FC1_2FC1), "zfs");
        assert_eq!(
            file_system_named(0x1234),
            "the file system of magic number 0x1234"
        );
        // The test's own temporary directory is there, and opened.
        let (directory, said) = temporary();
        let head = format!("the run's temporary files: {}, on ", directory.display());
        assert!(said.starts_with(&head), "{said}");
        // One that is not there is said so.
        let gone = tempfile::tempdir().expect("a directory of the test's own");
        let said = lying(&gone.path().join("gone"));
        assert!(said.starts_with("which could not be opened: "), "{said}");
    }
}
