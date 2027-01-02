// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/proc.rs`; the message catalogue's look-up and
//! every other platform's code cut; English only; a job control mode refused
//! by a type of its own, a process's and a job's fields all public and read
//! without accessors that only pass them through, the list of disowned processes read as it stands after a panic, a reaped process
//! without arguments logged by an empty name, the standard streams flushed by
//! the Shell's one helper, and its names, errors, documentation and tests by
//! atomos's rules.
//!
//! Utilities for keeping track of jobs, processes and subshells, as well as signal handling
//! functions for tracking children. These functions do not themselves launch new processes,
//! the exec library will call proc to create representations of the running jobs as needed.

use std::{
    cell::{Cell, Ref, RefCell, RefMut},
    fs,
    num::NonZeroU32,
    os::fd::RawFd,
    rc::Rc,
    sync::{
        Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
};

use atomos_aosh_common::{Timepoint, escape, timef};
use atomos_aosh_widestring::ToWString;
use libc::{
    EXIT_SUCCESS, SIG_IGN, SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGINT, SIGPIPE, SIGQUIT, SIGSEGV,
    SIGSYS, SIGTTOU, STDOUT_FILENO, WCONTINUED, WEXITSTATUS, WIFCONTINUED, WIFEXITED, WIFSIGNALED,
    WIFSTOPPED, WNOHANG, WSTOPSIG, WTERMSIG, WUNTRACED,
};
use nix::{
    sys::{
        signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, kill, killpg},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::{Pid as NullablePid, SysconfVar, getpgrp, sysconf},
};

use crate::{
    ast,
    env::Statuses,
    event::{self, Event},
    flog::{flog, flogf},
    function::FunctionProperties,
    global_safety::RelaxedAtomicBool,
    io::IoChain,
    job_group::{JobGroup, MaybeJobId},
    parse_tree::NodeRef,
    parser::{Block, Parser},
    prelude::*,
    reader::{fish_is_unwinding_for_exit, reader_schedule_prompt_repaint},
    redirection::RedirectionSpecList,
    screen::flush_standard_streams,
    signal::{RawSignal, signal_set_handlers_once},
    topic_monitor::{self, GenerationsList, Topic},
    wait_handle::{WaitHandle, WaitHandleRef, WaitHandleStore},
    wutil::{perror_nix, wbasename},
};

/// Types of processes.
#[derive(Debug, Default)]
pub enum ProcessType {
    /// A regular external command.
    #[default]
    External,
    /// A builtin command. The builtin name is stored in `argv[0]`.
    Builtin,
    /// A shellscript function.
    /// The function name is stored in `argv[0]`.
    Function {
        /// Function properties, captured after argument expansion.
        props: Option<Arc<FunctionProperties>>,
    },
    /// A block of commands, represented as a node.
    /// This is always either block, ifs, or switchs, never boolean or decorated.
    BlockNode(NodeRef<ast::Statement>),
    /// The exec builtin.
    Exec,
}

/// Which jobs the Shell runs under job control (`status job-control`): each in a process group
/// of its own that may own the terminal.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum JobControl {
    /// Every job (`full`).
    All,
    /// The jobs of an interactive session alone (`interactive`), the default.
    Interactive,
    /// No job (`none`).
    None,
}

/// A word that names no job control mode: neither `full`, `interactive` nor `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownJobControl;

impl TryFrom<&wstr> for JobControl {
    type Error = UnknownJobControl;

    fn try_from(value: &wstr) -> Result<Self, Self::Error> {
        if value == "full" {
            Ok(JobControl::All)
        } else if value == "interactive" {
            Ok(JobControl::Interactive)
        } else if value == "none" {
            Ok(JobControl::None)
        } else {
            Err(UnknownJobControl)
        }
    }
}

/// A number of clock ticks.
pub type ClockTicks = u64;

/// Return clock ticks in seconds, or 0 on failure.
/// This uses `sysconf(_SC_CLK_TCK)` to convert to seconds.
#[must_use]
#[expect(
    clippy::cast_precision_loss,
    reason = "a percentage of processor use: a count of ticks or ticks a second beyond 2^52, where a float rounds, is no count a process reaches"
)]
pub fn clock_ticks_to_seconds(ticks: ClockTicks) -> f64 {
    match sysconf(SysconfVar::CLK_TCK) {
        Ok(Some(clock_ticks_per_sec)) if clock_ticks_per_sec > 0 => {
            ticks as f64 / clock_ticks_per_sec as f64
        }
        _ => 0.0,
    }
}

/// A job group as the jobs and the processes of one command line share it.
pub type JobGroupRef = Arc<JobGroup>;

/// A `ProcStatus` is a value type that encapsulates logic around exited vs stopped vs signalled,
/// etc. It contains an i32 status, or None if the status should be ignored (e.g. for builtin set).
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcStatus(Option<i32>);

impl ProcStatus {
    fn new(status: Option<i32>) -> Self {
        ProcStatus(status)
    }

    /// Returns the raw `i32` status value, or 0 if empty.
    fn status(self) -> i32 {
        self.0.unwrap_or(0)
    }

    /// Returns the `empty` field.
    ///
    /// If `empty` is `true` then there is no actual status to report (e.g. background or variable
    /// assignment).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    /// Encode a return value `ret` and signal `sig` into a status value like `waitpid()` does.
    const fn w_exitcode(ret: i32, sig: i32) -> i32 {
        // This is W_EXITCODE(ret, sig), which libc does not expose on every target.
        // Either signal and then status, or status and then signal.
        if WEXITSTATUS(0x007f) == 0x007f {
            (sig << 8) | ret
        } else {
            (ret << 8) | sig
        }
    }

    /// Construct from a status returned from a waitpid call.
    #[must_use]
    pub fn from_waitpid(status: i32) -> ProcStatus {
        ProcStatus::new(Some(status))
    }

    /// Construct directly from an exit code.
    ///
    /// # Panics
    ///
    /// Where `ret` is no exit code, 0 to 255: a failed `waitpid()` or a builtin's invalid status.
    #[must_use]
    pub fn from_exit_code(ret: i32) -> ProcStatus {
        assert!(
            ret >= 0,
            "an exit code is no failed waitpid()'s answer and no negative builtin status"
        );

        const {
            let zero_code = ProcStatus::w_exitcode(0, 0);
            assert!(
                WIFEXITED(zero_code),
                "Synthetic exit status not reported as exited"
            );
        }

        assert!(
            ret < 256,
            "an exit code is below 256, as a process's exit status holds it"
        );
        ProcStatus::new(Some(Self::w_exitcode(ret, 0 /* sig */)))
    }

    /// Construct directly from a signal.
    #[must_use]
    pub fn from_signal(signal: RawSignal) -> ProcStatus {
        ProcStatus::new(Some(Self::w_exitcode(0 /* ret */, signal.code())))
    }

    /// Construct an empty status (e.g. `set foo bar`).
    #[must_use]
    pub fn empty() -> ProcStatus {
        ProcStatus::new(None)
    }

    /// Return if we are stopped (as in SIGSTOP).
    #[must_use]
    pub fn stopped(&self) -> bool {
        WIFSTOPPED(self.status())
    }

    /// Return if we are continued (as in SIGCONT).
    #[must_use]
    pub fn continued(&self) -> bool {
        WIFCONTINUED(self.status())
    }

    /// Return if we exited normally (not a signal).
    #[must_use]
    pub fn normal_exited(&self) -> bool {
        WIFEXITED(self.status())
    }

    /// Return if we exited because of a signal.
    #[must_use]
    pub fn signal_exited(&self) -> bool {
        WIFSIGNALED(self.status())
    }

    /// The signal that stopped the process.
    ///
    /// # Panics
    ///
    /// Where the status is no stop.
    #[must_use]
    pub fn stop_signal(&self) -> libc::c_int {
        assert!(self.stopped(), "Process is not signal stopped");
        WSTOPSIG(self.status())
    }

    /// Return the signal code, given that we signal exited.
    ///
    /// # Panics
    ///
    /// Where the process did not end by a signal.
    #[must_use]
    pub fn signal_code(&self) -> libc::c_int {
        assert!(self.signal_exited(), "Process is not signal exited");
        WTERMSIG(self.status())
    }

    /// Return the exit code, given that we normal exited.
    ///
    /// # Panics
    ///
    /// Where the process did not exit by itself.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        assert!(self.normal_exited(), "Process is not normal exited");
        let Ok(code) = u8::try_from(WEXITSTATUS(self.status())) else {
            panic!("WEXITSTATUS answers the status's low eight bits, a byte");
        };
        code
    }

    /// Return if this status represents success.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.normal_exited() && i32::from(self.exit_code()) == EXIT_SUCCESS
    }

    /// Return the value appropriate to populate $status.
    ///
    /// # Panics
    ///
    /// Where the status is neither an exit, an end by a signal nor a stop: a continued process's,
    /// which no job's status is taken from.
    #[must_use]
    pub fn status_value(&self) -> i32 {
        if self.signal_exited() {
            128 + self.signal_code()
        } else if self.normal_exited() {
            i32::from(self.exit_code())
        } else if self.stopped() {
            128 + self.stop_signal()
        } else {
            panic!("a status taken for $status is an exit, an end by a signal or a stop")
        }
    }
}

/// A structure representing a "process" internal to fish. This is backed by a pthread instead of a
/// separate process.
#[derive(Debug)]
pub struct InternalProc {
    /// An identifier for internal processes.
    /// This is used for logging purposes only.
    internal_proc_id: u64,

    /// If the process has exited, its status code.
    /// Note the presence of a `ProcStatus` (even if empty) indicates that this process
    /// has exited.
    status: OnceLock<ProcStatus>,
}

impl InternalProc {
    /// A process not yet exited, with the next internal process ID.
    #[expect(
        clippy::new_without_default,
        reason = "each internal process takes the next ID, which a default value would hide"
    )]
    #[must_use]
    pub fn new() -> Self {
        static NEXT_PROC_ID: AtomicU64 = AtomicU64::new(0);
        Self {
            internal_proc_id: NEXT_PROC_ID.fetch_add(1, Ordering::SeqCst),
            status: OnceLock::new(),
        }
    }

    /// Return if this process has exited.
    pub fn exited(&self) -> bool {
        self.status.get().is_some()
    }

    /// Mark this process as having exited with the given `status`.
    ///
    /// # Panics
    ///
    /// Where it was marked exited already: an internal process exits once.
    pub fn mark_exited(&self, status: ProcStatus) {
        let first = self.status.set(status).is_ok();
        assert!(first, "an internal process is marked exited once");
        topic_monitor::principal().post(Topic::InternalExit);
        flog!(
            proc_internal_proc,
            "Internal proc",
            self.internal_proc_id,
            "exited with status",
            status.status_value()
        );
    }

    /// The status the process exited with.
    ///
    /// # Panics
    ///
    /// Where it has not exited: a caller asks [`Self::exited`] first.
    #[must_use]
    pub fn get_status(&self) -> ProcStatus {
        let Some(status) = self.status.get() else {
            panic!("an internal process's status is read once it exited");
        };
        *status
    }

    /// The internal process's ID, for the log alone.
    #[must_use]
    pub fn get_id(&self) -> u64 {
        self.internal_proc_id
    }
}

/// A type-safe equivalent to [`libc::pid_t`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(NonZeroU32);

impl Pid {
    /// The process ID `pid`.
    ///
    /// # Panics
    ///
    /// Where `pid` is not above zero, which names no one process.
    #[inline]
    #[must_use]
    pub fn new(pid: i32) -> Self {
        let Some(pid) = u32::try_from(pid).ok().and_then(NonZeroU32::new) else {
            panic!("a process ID is above zero: {pid}");
        };
        Self(pid)
    }

    /// The process ID as the system's calls take it.
    #[inline]
    #[must_use]
    pub fn get(&self) -> i32 {
        // Made from a positive `i32`, so it fits back unchanged.
        self.0.get().cast_signed()
    }

    /// The process ID as libc's `pid_t`.
    #[inline]
    #[must_use]
    pub fn as_pid_t(&self) -> libc::pid_t {
        self.get()
    }

    /// The process ID as nix's `Pid`, which may also be zero.
    #[inline]
    #[must_use]
    pub fn as_nullable_pid(&self) -> NullablePid {
        NullablePid::from_raw(self.as_pid_t())
    }

    /// The process ID of nix's `Pid`, which does not guarantee non-zero values.
    /// It is safe to use this on the result of nix's getpid, since getpid does not fail, and the ID
    /// of the calling process is never 0.
    ///
    /// # Panics
    ///
    /// Where `pid` is not above zero.
    #[inline]
    #[must_use]
    pub fn from_nullable_pid_unchecked(pid: NullablePid) -> Self {
        Self::new(pid.as_raw())
    }
}

impl std::fmt::Display for Pid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.get(), f)
    }
}

impl ToWString for Pid {
    fn to_wstring(&self) -> WString {
        self.get().to_wstring()
    }
}

impl atomos_aosh_printf::ToArg<'static> for Pid {
    fn to_arg(self) -> atomos_aosh_printf::Arg<'static> {
        self.get().to_arg()
    }
}

/// A structure representing a single fish process. Contains variables for tracking process state
/// and the process argument list. Actually, a fish process can be either a regular external
/// process, an internal builtin which may or may not spawn a fake IO process during execution, a
/// shellscript function or a block of commands to be evaluated by calling eval. Lastly, this
/// process can be the result of an exec command. The role of this process is determined by the
/// type field, which can be one of [`ProcessType::External`], [`ProcessType::Builtin`],
/// [`ProcessType::Function`], [`ProcessType::Exec`].
///
/// The process contains information on how the process should be started, such as command name
/// and arguments, as well as runtime information on the status of the actual physical process which
/// represents it. Shellscript functions, builtins and blocks of code may all need to spawn an
/// external process that handles the piping and redirecting of IO for them.
///
/// Its fields are all public: a record the parser fills and the executor reads, whose
/// invariants (a process ID set once, a status read where it exited) its cells hold.
///
/// If the process is of type [`ProcessType::External`] or [`ProcessType::Exec`], `argv` is the argument
/// array and `actual_cmd` is the absolute path of the command to execute.
///
/// If the process is of type [`ProcessType::Builtin`], `argv` is the argument vector, and `argv[0]` is
/// the name of the builtin command.
///
/// If the process is of type [`ProcessType::Function`], `argv` is the argument vector, and `argv[0]` is
/// the name of the shellscript function.
#[derive(Debug, Default)]
pub struct Process {
    /// Whether the process is the first in its job.
    pub is_first_in_job: bool,
    /// Whether the process is the last in its job.
    pub is_last_in_job: bool,

    /// Type of process.
    pub typ: ProcessType,

    /// The expanded variable assignments for this process, as specified by the `a=b cmd` syntax.
    pub variable_assignments: Vec<ConcreteAssignment>,

    /// Actual command to pass to exec in case of [`ProcessType::External`] or
    /// [`ProcessType::Exec`].
    pub actual_cmd: WString,

    /// Generation counts for reaping.
    pub gens: Cell<GenerationsList>,

    /// Process ID or `None` where not available.
    pub pid: OnceLock<Pid>,

    /// If we are an "internal process," that process.
    pub internal_proc: RefCell<Option<Arc<InternalProc>>>,

    /// File descriptor that pipe output should bind to.
    pub pipe_write_fd: RawFd,

    /// True if process has completed.
    pub completed: RelaxedAtomicBool,

    /// True if process has stopped.
    pub stopped: RelaxedAtomicBool,

    /// If set, this process is (or will become) the pgroup leader.
    /// This is only meaningful for external processes.
    pub leads_pgrp: bool,

    /// Whether we have generated a `proc_exit` event.
    pub posted_proc_exit: RelaxedAtomicBool,

    /// Reported status value.
    pub status: Cell<ProcStatus>,

    /// The processor time the process had used when `jobs` last looked, and when that was.
    pub last_times: Cell<ProcTimes>,

    /// The arguments, the command's name first.
    pub argv: Vec<WString>,

    /// The process's own redirections.
    pub proc_redirection_specs: RedirectionSpecList,

    /// The wait handle. This is constructed lazily, and cached.
    /// This may be null.
    pub wait_handle: RefCell<Option<WaitHandleRef>>,
}

/// A process's use of processor time as `jobs` last read it.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcTimes {
    /// Last time of cpu time check, in seconds (per timef).
    pub time: Timepoint,
    /// Number of jiffies spent in process at last cpu time check.
    pub jiffies: ClockTicks,
}

/// A variable assignment of a command (`a=b cmd`), its values expanded.
#[derive(Debug)]
pub struct ConcreteAssignment {
    /// The variable's name.
    pub variable_name: WString,
    /// Its values, expanded.
    pub values: Vec<WString>,
}

impl ConcreteAssignment {
    /// The assignment of `values` to the variable `variable_name`.
    #[must_use]
    pub fn new(variable_name: WString, values: Vec<WString>) -> Self {
        Self {
            variable_name,
            values,
        }
    }
}

impl Process {
    /// An external process, not yet started, of no arguments.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Retrieves the associated [`libc::pid_t`], `None` if unset.
    #[inline]
    #[must_use]
    pub fn pid(&self) -> Option<Pid> {
        self.pid.get().copied()
    }

    /// Whether the process has a process ID: an external process that started.
    #[inline]
    #[must_use]
    pub fn has_pid(&self) -> bool {
        self.pid().is_some()
    }

    /// Sets the process' pid.
    ///
    /// # Panics
    ///
    /// Where a pid has already been set: a process starts once.
    pub fn set_pid(&self, pid: Pid) {
        let first = self.pid.set(pid).is_ok();
        assert!(first, "a process's ID is set once, when it starts");
    }

    /// Returns `argv[0]`.
    #[must_use]
    pub fn argv0(&self) -> Option<&wstr> {
        self.argv.first().map(WString::as_utfstr)
    }

    /// Returns the status.
    #[inline]
    #[must_use]
    pub fn status(&self) -> ProcStatus {
        self.status.get()
    }

    /// Store the current topic generations. That is, right before the process is launched, record
    /// the generations of all topics; then we can tell which generation values have changed after
    /// launch. This helps us avoid spurious waitpid calls.
    pub fn check_generations_before_launch(&self) {
        self.gens
            .set(topic_monitor::principal().current_generations());
    }

    /// Mark that this process was part of a pipeline which was aborted.
    /// The process was never successfully launched; give it a status of `EXIT_FAILURE`.
    pub fn mark_aborted_before_launch(&self) {
        self.completed.store(true);
        // The status may have already been set to e.g. STATUS_NOT_EXECUTABLE.
        // Only stomp a successful status.
        if self.status().is_success() {
            self.status
                .set(ProcStatus::from_exit_code(libc::EXIT_FAILURE));
        }
    }

    /// Return whether this process type is internal (block, function, or builtin).
    #[must_use]
    pub fn is_internal(&self) -> bool {
        match self.typ {
            ProcessType::Builtin | ProcessType::Function { .. } | ProcessType::BlockNode(_) => true,
            ProcessType::External | ProcessType::Exec => false,
        }
    }

    /// Whether the process is a builtin.
    #[must_use]
    pub fn is_builtin(&self) -> bool {
        matches!(self.typ, ProcessType::Builtin)
    }

    /// Whether the process is a function.
    #[must_use]
    pub fn is_function(&self) -> bool {
        matches!(self.typ, ProcessType::Function { .. })
    }

    /// Whether the process is a block of commands.
    #[must_use]
    pub fn is_block_node(&self) -> bool {
        matches!(self.typ, ProcessType::BlockNode(_))
    }

    /// Whether the process is an external command.
    #[must_use]
    pub fn is_external(&self) -> bool {
        matches!(self.typ, ProcessType::External)
    }

    /// Whether the process is `exec`, which the command replaces the Shell by.
    #[must_use]
    pub fn is_exec(&self) -> bool {
        matches!(self.typ, ProcessType::Exec)
    }

    /// Return the wait handle for the process, if it exists.
    #[must_use]
    pub fn wait_handle(&self) -> Option<WaitHandleRef> {
        self.wait_handle.borrow().clone()
    }

    /// Whether the process is stopped.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load()
    }

    /// Whether the process has ended.
    #[must_use]
    pub fn is_completed(&self) -> bool {
        self.completed.load()
    }

    /// Create a wait handle for the process.
    /// As a process does not know its job ID, we pass it in.
    /// Note this will return null if the process is not waitable (has no pid).
    pub fn make_wait_handle(&self, jid: InternalJobId) -> Option<WaitHandleRef> {
        let pid = self.pid()?;
        if self.wait_handle.borrow().is_none() {
            self.wait_handle.replace(Some(WaitHandle::new(
                pid,
                jid,
                wbasename(&self.actual_cmd).to_owned(),
            )));
        }
        self.wait_handle()
    }
}

/// A set of jobs properties. These are immutable: they do not change for the lifetime of the
/// job.
#[derive(Debug, Clone, Copy, Default)]
pub struct JobProperties {
    /// Whether the specified job is a part of a subshell, event handler or some other form of
    /// special job that should not be reported.
    pub skip_notification: bool,

    /// Whether the job had the background ampersand when constructed, e.g. /bin/echo foo &
    /// Note that a job may move between foreground and background; this just describes what the
    /// initial state should be.
    pub initial_background: bool,

    /// Whether this job was created as part of an event handler.
    pub from_event_handler: bool,
}

/// Flags associated with the job.
#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "five facts of a job, each set and read on its own; no two of them are states of one thing"
)]
pub struct JobFlags {
    /// Whether the specified job is completely constructed: every process in the job has been
    /// forked, etc.
    pub constructed: bool,

    /// Whether the user has been notified that this job is stopped (if it is).
    pub notified_of_stop: bool,

    /// Whether the exit status should be negated. This flag can only be set by the not builtin.
    /// Two "not" prefixes on a single job cancel each other out.
    pub negate: bool,

    /// This job is disowned, and should be removed from the active jobs list.
    pub disown_requested: bool,

    /// Indicates that we are the "group root." Any other jobs using this tree are nested.
    pub is_group_root: bool,
}

/// The non user-visible, never-recycled job ID.
/// Every job has a unique positive value for this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct InternalJobId(u64);

/// A struct representing a job. A job is a pipeline of one or more processes.
///
/// Its fields are all public: a record the parser fills and the executor reads.
#[derive(Debug, Default)]
pub struct Job {
    /// Set of immutable job properties.
    pub properties: JobProperties,

    /// The original command which led to the creation of this job. It is used for displaying
    /// messages about job status on the terminal.
    pub command_str: WString,

    /// All the processes in this job.
    pub processes: Box<[Process]>,

    /// The group containing this job.
    /// This is never cleared.
    pub group: Option<JobGroupRef>,

    /// A non-user-visible, never-recycled job ID.
    pub internal_job_id: InternalJobId,

    /// Flags associated with the job.
    pub job_flags: RefCell<JobFlags>,
}

impl Job {
    /// A job of the command line `command_str`, with the next internal job ID and no process yet.
    #[must_use]
    pub fn new(properties: JobProperties, command_str: WString) -> Self {
        static NEXT_INTERNAL_JOB_ID: AtomicU64 = AtomicU64::new(1);
        Job {
            properties,
            command_str,
            internal_job_id: InternalJobId(NEXT_INTERNAL_JOB_ID.fetch_add(1, Ordering::Relaxed)),
            ..Default::default()
        }
    }

    /// The job's group.
    ///
    /// # Panics
    ///
    /// Where the job has none yet: the parser gives a job its group before the job runs.
    #[must_use]
    pub fn group(&self) -> &JobGroup {
        let Some(group) = &self.group else {
            panic!("a job is given its group before it runs");
        };
        group
    }

    /// A read-only view of external processes running in the job's process list.
    ///
    /// Equivalent to `processes.iter().filter(|p| p.pid.is_some())`.
    #[inline]
    pub fn external_procs(&self) -> impl Iterator<Item = &Process> {
        self.processes.iter().filter(|p| p.has_pid())
    }

    /// Return whether it is OK to reap a given process. Sometimes we want to defer reaping a
    /// process if it is the group leader and the job is not yet constructed, because then we might
    /// also reap the process group and then we cannot add new processes to the group.
    #[must_use]
    pub fn can_reap(&self, p: &Process) -> bool {
        !(
            // Can't reap twice.
            p.is_completed() ||
            // Can't reap the group leader in an under-construction job.
            (!self.is_constructed() && self.pgid() == p.pid())
        )
    }

    /// Returns a truncated version of the job string. Used when a message has already been emitted
    /// containing the full job string and job ID, but using the job ID alone would be confusing
    /// due to reuse of freed job ids. Prevents overloading the debug comments with the full,
    /// untruncated job string when we don't care what the job is, only which of the currently
    /// running jobs it is.
    #[must_use]
    pub fn preview(&self) -> WString {
        let Some(first) = self.processes.first() else {
            return WString::new();
        };
        // Note argv0 may be empty in e.g. a block process.
        first.argv0().unwrap_or(L!("null")).to_owned() + L!("...")
    }

    /// Return our pgid, or none if we don't have one, or are internal to fish
    /// This never returns fish's own pgroup.
    #[must_use]
    pub fn pgid(&self) -> Option<Pid> {
        self.group().pgid()
    }

    /// Return the pid of the last external process in the job.
    /// This may be none if the job consists of just internal fish functions or builtins.
    /// This will never be fish's own pid.
    #[must_use]
    pub fn last_pid(&self) -> Option<Pid> {
        self.external_procs().last().and_then(Process::pid)
    }

    /// The id of this job.
    /// This is user-visible, is recycled, and may be -1.
    #[must_use]
    pub fn job_id(&self) -> MaybeJobId {
        self.group().job_id()
    }

    /// Access the job flags.
    pub fn flags(&self) -> Ref<'_, JobFlags> {
        self.job_flags.borrow()
    }

    /// Access mutable job flags.
    pub fn flags_mut(&self) -> RefMut<'_, JobFlags> {
        self.job_flags.borrow_mut()
    }

    /// Return if we want job control.
    #[must_use]
    pub fn wants_job_control(&self) -> bool {
        self.group().wants_job_control()
    }

    /// Whether the job may own the terminal: its group is in the foreground and it has an
    /// external process to hand the terminal to.
    #[must_use]
    pub fn entitled_to_terminal(&self) -> bool {
        self.group().is_foreground() && self.processes.iter().any(|p| !p.is_internal())
    }

    /// Return whether this job is initially going to run in the background, because & was
    /// specified.
    #[must_use]
    pub fn is_initially_background(&self) -> bool {
        self.properties.initial_background
    }

    /// Mark this job as constructed.
    ///
    /// # Panics
    ///
    /// Where the job was marked constructed already: it is constructed once.
    pub fn mark_constructed(&self) {
        assert!(!self.is_constructed(), "Job was already constructed");
        self.flags_mut().constructed = true;
    }

    /// Return whether we have internal or external procs, respectively.
    /// Internal procs are builtins, blocks, and functions.
    /// External procs include exec and external.
    #[must_use]
    pub fn has_external_proc(&self) -> bool {
        self.processes.iter().any(|p| !p.is_internal())
    }

    /// Return whether this job, when run, will want a job ID.
    /// Jobs that are only a single internal block do not get a job ID.
    #[must_use]
    pub fn wants_job_id(&self) -> bool {
        self.processes.len() > 1
            || !self.processes[0].is_internal()
            || self.is_initially_background()
    }

    /// The job has been fully constructed, i.e. all its member processes have been launched
    #[must_use]
    pub fn is_constructed(&self) -> bool {
        self.flags().constructed
    }

    /// The job is complete, i.e. all its member processes have been reaped
    /// Return true if all processes in the job have completed.
    ///
    /// # Panics
    ///
    /// Where the job has no process: the parser makes no job of none.
    #[must_use]
    pub fn is_completed(&self) -> bool {
        assert!(
            !self.processes.is_empty(),
            "a job holds at least one process"
        );
        self.processes.iter().all(Process::is_completed)
    }

    /// The job is in a stopped state
    /// Return true if all processes in the job are stopped or completed, and there is at least one
    /// stopped process.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        let mut has_stopped = false;
        for p in &self.processes {
            if !p.is_completed() && !p.is_stopped() {
                return false;
            }
            has_stopped |= p.is_stopped();
        }
        has_stopped
    }
    /// The job is OK to be externally visible, e.g. to the user via `jobs`
    #[must_use]
    pub fn is_visible(&self) -> bool {
        !self.is_completed() && self.is_constructed() && !self.flags().disown_requested
    }

    /// Whether the job's changes go unreported: a subshell's, an event handler's and the like.
    #[must_use]
    pub fn skip_notification(&self) -> bool {
        self.properties.skip_notification
    }

    /// Whether the job was made by an event handler.
    #[must_use]
    pub fn from_event_handler(&self) -> bool {
        self.properties.from_event_handler
    }

    /// Return whether this job's group is in the foreground.
    #[must_use]
    pub fn is_foreground(&self) -> bool {
        self.group().is_foreground()
    }

    /// Return whether we should post `job_exit` events.
    #[must_use]
    pub fn posts_job_exit_events(&self) -> bool {
        // Only report root job exits.
        // For example in `ls | begin ; cat ; end` we don't need to report the cat sub-job.
        if !self.flags().is_group_root {
            return false;
        }

        // Only jobs with external processes post job_exit events.
        self.has_external_proc()
    }

    /// Run ourselves. Returning once we complete or stop.
    pub fn continue_job(&self, parser: &mut Parser, block_io: Option<&IoChain>) {
        flogf!(
            proc_job_run,
            "Run job %d (%s), %s, %s",
            self.job_id(),
            &self.command_str,
            if self.is_completed() {
                "COMPLETED"
            } else {
                "UNCOMPLETED"
            },
            if parser.scope().is_interactive {
                "INTERACTIVE"
            } else {
                "NON-INTERACTIVE"
            }
        );

        // Wait for the status of our own job to change.
        while !fish_is_unwinding_for_exit() && !self.is_stopped() && !self.is_completed() {
            process_mark_finished_children(parser, /*block_ok=*/ true, block_io);
        }
        // Set $status only if we are in the foreground and the last process in the job has
        // finished.
        if self.is_completed()
            && let Some(last) = self.processes.last()
            && (last.status().normal_exited() || last.status().signal_exited())
            && let Some(statuses) = self.statuses()
        {
            parser.set_last_statuses(statuses);
            parser.libdata_mut().status_count += 1;
        }
    }

    /// Prepare to resume a stopped job by sending SIGCONT and clearing the stopped flag.
    /// Return true on success, false if we failed to send the signal.
    pub fn resume(&self) -> bool {
        self.flags_mut().notified_of_stop = false;
        if !self.signal(Signal::SIGCONT) {
            flogf!(
                proc_pgroup,
                "Failed to send SIGCONT to procs in job %s",
                &self.command_str
            );
            return false;
        }

        // Reset the status of each process instance
        for p in &self.processes {
            p.stopped.store(false);
        }
        true
    }

    /// Send the specified signal to all processes in this job.
    /// Return true on success, false on failure.
    pub fn signal(&self, signal: Signal) -> bool {
        if let Some(pgid) = self.group().pgid() {
            if let Err(error) = killpg(pgid.as_nullable_pid(), signal) {
                perror_nix(&format!("killpg({pgid}, {})", signal.as_str()), error);
                return false;
            }
        } else {
            // This job lives in fish's pgroup and we need to signal procs individually.
            for p in self.external_procs() {
                if let Some(pid) = p.pid()
                    && !p.is_completed()
                    && kill(pid.as_nullable_pid(), signal).is_err()
                {
                    return false;
                }
            }
        }
        true
    }

    /// Returns the statuses for this job.
    #[must_use]
    pub fn statuses(&self) -> Option<Statuses> {
        let mut st = Statuses::default();
        let mut has_status = false;
        let mut laststatus = 0;
        st.pipestatus.resize(self.processes.len(), 0);
        for (i, p) in self.processes.iter().enumerate() {
            let status = p.status();
            if status.is_empty() {
                // Corner case for if a variable assignment is part of a pipeline.
                // e.g. `false | set foo bar | true` will push 1 in the second spot,
                // for a complete pipestatus of `1 1 0`.
                st.pipestatus[i] = laststatus;
                continue;
            }
            if status.signal_exited() {
                st.kill_signal = Some(RawSignal::new(status.signal_code()));
            }
            laststatus = status.status_value();
            has_status = true;
            st.pipestatus[i] = status.status_value();
        }
        if !has_status {
            return None;
        }
        st.status = if self.flags().negate {
            i32::from(laststatus == 0)
        } else {
            laststatus
        };
        Some(st)
    }
}

/// Whether this shell is attached to a tty.
#[must_use]
pub fn is_interactive_session() -> bool {
    IS_INTERACTIVE_SESSION.load()
}

/// Records whether this shell is attached to a tty.
pub fn set_interactive_session(flag: bool) {
    IS_INTERACTIVE_SESSION.store(flag);
}
static IS_INTERACTIVE_SESSION: RelaxedAtomicBool = RelaxedAtomicBool::new(false);

/// Whether we are a login shell.
#[must_use]
pub fn get_login() -> bool {
    IS_LOGIN.load()
}

/// Records that the Shell is a login shell (`--login`, or a name that starts with `-`).
pub fn mark_login() {
    IS_LOGIN.store(true);
}
static IS_LOGIN: RelaxedAtomicBool = RelaxedAtomicBool::new(false);

/// If this flag is set, fish will never fork or run execve. It is used to put fish into a syntax
/// verifier mode where fish tries to validate the syntax of a file but doesn't actually do
/// anything.
#[must_use]
pub fn no_exec() -> bool {
    IS_NO_EXEC.load()
}

/// Puts the Shell into the mode of `--no-execute`, which checks the syntax and runs nothing.
pub fn mark_no_exec() {
    IS_NO_EXEC.store(true);
}
static IS_NO_EXEC: RelaxedAtomicBool = RelaxedAtomicBool::new(false);

/// The current job control mode.
#[must_use]
pub fn get_job_control_mode() -> JobControl {
    unsafe { std::mem::transmute(JOB_CONTROL_MODE.load(Ordering::Relaxed)) }
}
/// Takes `mode` as the job control mode (`status job-control`); under [`JobControl::All`] the
/// Shell ignores SIGTTOU from then on.
pub fn set_job_control_mode(mode: JobControl) {
    JOB_CONTROL_MODE.store(mode as u8, Ordering::Relaxed);

    // HACK: when fish (or any shell) launches a job with job control, it will put the job into its
    // own pgroup and call tcsetpgrp() to allow that pgroup to own the terminal (making fish a
    // background process). When the job finishes, fish will try to reclaim the terminal via
    // tcsetpgrp(), but as fish is now a background process it will receive SIGTTOU and stop! Ensure
    // that doesn't happen by ignoring SIGTTOU.
    // Note that if we become interactive, we also ignore SIGTTOU.
    if mode == JobControl::All {
        unsafe {
            libc::signal(SIGTTOU, SIG_IGN);
        }
    }
}
static JOB_CONTROL_MODE: AtomicU8 = AtomicU8::new(JobControl::Interactive as u8);

/// Notify the user about stopped or terminated jobs, and delete completed jobs from the job list.
/// If `interactive` is set, allow removing interactive jobs; otherwise skip them.
/// Return whether text was printed to stdout.
pub fn job_reap(parser: &mut Parser, interactive: bool, block_io: Option<&IoChain>) -> bool {
    // Early out for the common case that there are no jobs.
    if parser.jobs().is_empty() {
        return false;
    }

    process_mark_finished_children(parser, /*block_ok=*/ false, block_io);
    process_clean_after_marking(parser, interactive)
}

/// Return the list of background jobs which we should warn the user about, if the user attempts to
/// exit. An empty result (common) means no such jobs.
#[must_use]
pub fn jobs_requiring_warning_on_exit(parser: &Parser) -> Vec<Rc<Job>> {
    let mut result = vec![];
    for job in parser.jobs() {
        if !job.is_foreground() && job.is_constructed() && !job.is_completed() {
            result.push(job.clone());
        }
    }
    result
}

/// Print the exit warning for the given jobs, which should have been obtained via
/// [`jobs_requiring_warning_on_exit`].
///
/// # Panics
///
/// Where a job has no started external process: a background job that has not completed has
/// one, and every started external process has a pid.
pub fn print_exit_warning_for_jobs(jobs: &[Rc<Job>]) {
    printf!("%s\n", L!("There are still jobs active:"));
    printf!("\n   PID  %s\n", L!("Command"));
    for j in jobs {
        let Some(pid) = j.external_procs().find_map(Process::pid) else {
            panic!("a running background job has an external process, which has a pid");
        };
        printf!("%6d  %s\n", pid, &j.command_str);
    }
    printf!(
        "\n%s\n",
        L!("A second attempt to exit will terminate them."),
    );
    printf!(
        "%s\n",
        L!("Use 'disown PID' to remove jobs from the list without terminating them."),
    );
    reader_schedule_prompt_repaint();
}

/// Use the procfs filesystem to look up how many jiffies of cpu time was used by a given pid. This
/// function is only available on systems with the procfs file entry 'stat', i.e. Linux.
#[must_use]
pub fn proc_get_jiffies(inpid: Pid) -> ClockTicks {
    if !*HAVE_PROC_STAT {
        return 0;
    }

    let filename = format!("/proc/{inpid}/stat");
    let Ok(stat) = fs::read(filename) else {
        return 0;
    };

    let mut timesstrs = stat.split(|c| *c == b' ').skip(13);
    let mut sum = 0;
    for _ in 0..4 {
        let Some(timestr) = timesstrs.next() else {
            return 0;
        };
        let Ok(timestr) = std::str::from_utf8(timestr) else {
            return 0;
        };
        let Ok(time) = str::parse::<u64>(timestr) else {
            return 0;
        };
        sum += time;
    }
    sum
}

/// Update process time usage for all processes by calling the [`proc_get_jiffies`] function for
/// every process of every job.
pub fn proc_update_jiffies(parser: &mut Parser) {
    for job in parser.jobs() {
        for p in job.external_procs() {
            if let Some(pid) = p.pid() {
                p.last_times.replace(ProcTimes {
                    time: timef(),
                    jiffies: proc_get_jiffies(pid),
                });
            }
        }
    }
}

/// Sets the signal handlers up, once, as a Shell that is not interactive has them.
pub fn proc_init() {
    signal_set_handlers_once(false);
}

/// Set the status of `proc` to `status`.
fn handle_child_status(job: &Job, proc: &Process, status: ProcStatus) {
    proc.status.set(status);
    if status.stopped() {
        proc.stopped.store(true);
    } else if status.continued() {
        proc.stopped.store(false);
    } else {
        proc.completed.store(true);
    }

    // If the child was killed by SIGINT or SIGQUIT, then cancel the entire group if interactive. If
    // not interactive, we have historically re-sent the signal to ourselves; however don't do that
    // if the signal is trapped (fish-shell issue 6649).
    // Note the asymmetry: if the fish process gets SIGINT we will run SIGINT handlers. If a child
    // process gets SIGINT we do not run SIGINT handlers; we just don't exit. This should be
    // rationalized.
    if status.signal_exited() {
        let sig = status.signal_code();
        if [SIGINT, SIGQUIT].contains(&sig) {
            if is_interactive_session() {
                // Mark the job group as cancelled.
                job.group().cancel_with_signal(RawSignal::new(sig));
            } else if !event::is_signal_observed(sig) {
                // Deliver the SIGINT or SIGQUIT signal to ourself since we're not interactive.
                let act =
                    SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty()).into();

                unsafe {
                    libc::sigaction(sig, &act, std::ptr::null_mut());
                    libc::kill(libc::getpid(), sig);
                }
            }
        }
    }
}

/// Wait for any process finishing, or receipt of a signal.
pub fn proc_wait_any(parser: &mut Parser) {
    process_mark_finished_children(parser, /*block_ok=*/ true, /*block_io=*/ None);
    let is_interactive = parser.scope().is_interactive;
    process_clean_after_marking(parser, is_interactive);
}

/// Send SIGHUP to the list `jobs`, excepting those which are in fish's pgroup.
pub fn hup_jobs(jobs: &[Rc<Job>]) {
    let fish_pgrp = getpgrp();
    for j in jobs {
        let Some(pgid) = j.pgid() else { continue };
        if pgid.as_nullable_pid() != fish_pgrp && !j.is_completed() {
            j.signal(Signal::SIGHUP);
            if j.is_stopped() {
                j.signal(Signal::SIGCONT);
            }

            // For most applications, the above alone is sufficient for the suspended process to
            // exit. But for TUI applications attached to the tty, when we SIGCONT them they might
            // immediately try to re-attach to the tty and end up immediately back in a stopped
            // state! In this case, when the shell exits and gives up control of the tty, the kernel
            // tty driver typically sends SIGHUP + SIGCONT on its own, and with the shell no longer
            // in control of the tty, the child process won't receive SIGTTOU this time around and
            // can properly handle the SIGHUP and exit.
        }
    }
}

/// Add a job to the list of PIDs/PGIDs we wait on even though they are not associated with any
/// jobs. Used to avoid zombie processes after disown.
pub fn add_disowned_job(j: &Job) {
    disowned_pids().extend(j.external_procs().filter_map(Process::pid));
}

/// Reap any pids in our disowned list that have exited. This is used to avoid zombies.
fn reap_disowned_pids() {
    // Remove the pid/pgid if it has exited or an error occurs (presumably ECHILD because the child does not exist).
    disowned_pids().retain(|pid| {
        match waitpid(pid.as_nullable_pid(), Some(WaitPidFlag::WNOHANG)) {
            Ok(
                WaitStatus::StillAlive
                | WaitStatus::Stopped(..)
                | WaitStatus::Continued(..)
                | WaitStatus::PtraceEvent(..)
                | WaitStatus::PtraceSyscall(..),
            ) => true,
            // It exited, or a signal ended it.
            Ok(_) => {
                flogf!(proc_reap_external, "Reaped disowned PID or PGID %d", pid);
                false
            }
            Err(_) => false,
        }
    });
}

/// A list of pids that have been disowned. They are kept around until either they exit or
/// we exit. Poll these from time-to-time to prevent zombie processes from happening
/// (fish-shell issue 5342).
static DISOWNED_PIDS: Mutex<Vec<Pid>> = Mutex::new(Vec::new());

/// The disowned pids, read as they stand where a thread panicked holding them: each change of
/// the list leaves it whole.
fn disowned_pids() -> MutexGuard<'static, Vec<Pid>> {
    DISOWNED_PIDS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The exit and signal generations of all reapable processes, the least of each: the exit
/// generation tells us if we have an exit; the signal generation allows for detecting SIGHUP and
/// SIGINT.
fn reapable_generations(parser: &Parser) -> GenerationsList {
    // Go through each process and figure out if and how it wants to be reaped.
    let mut reapgens = GenerationsList::invalid();
    for j in parser.jobs() {
        for proc in &j.processes {
            if !j.can_reap(proc) {
                continue;
            }

            let procgens = proc.gens.get();
            if proc.has_pid() {
                // Reaps with a pid.
                reapgens.sigchld = reapgens.sigchld.min(procgens.sigchld);
                reapgens.sighupintterm = reapgens.sighupintterm.min(procgens.sighupintterm);
            }
            if proc.internal_proc.borrow().is_some() {
                // Reaps with an internal process.
                reapgens.internal_exit = reapgens.internal_exit.min(procgens.internal_exit);
                reapgens.sighupintterm = reapgens.sighupintterm.min(procgens.sighupintterm);
            }
        }
    }
    reapgens
}

/// See if any reapable processes have exited, and mark them accordingly.
/// Where none has and `block_ok` is set, block until one has (or until we receive a signal).
fn process_mark_finished_children(parser: &mut Parser, block_ok: bool, block_io: Option<&IoChain>) {
    let mut reapgens = reapable_generations(parser);

    // Now check for changes, optionally waiting.
    if !topic_monitor::principal().check(&mut reapgens, block_ok) {
        // Nothing changed.
        return;
    }

    // We got some changes. Since we last checked we received SIGCHLD, and or HUP/INT.
    // Update the hup/int generations and reap any reapable processes.
    // We structure this as two loops for some simplicity.
    // First reap all pids.
    for j in parser.jobs() {
        for proc in &j.processes {
            // Check if it is an external proc (has a pid) and is reapable.
            let Some(own_pid) = proc.pid() else {
                continue;
            };
            if !j.can_reap(proc) {
                continue;
            }
            // Always update the signal hup/int gen.
            // Check for a new sigchild - if we got one then waitpid().
            let mut procgens = proc.gens.get();
            procgens.sighupintterm = reapgens.sighupintterm;
            let got_new_sigchld = procgens.sigchld != reapgens.sigchld;
            if got_new_sigchld {
                procgens.sigchld = reapgens.sigchld;
            }
            proc.gens.set(procgens);

            // Nothing to do if we did not get a new sigchld.
            if !got_new_sigchld {
                continue;
            }

            // Ok, we are reapable. Run waitpid()!
            let mut statusv: libc::c_int = -1;
            let pid = unsafe {
                libc::waitpid(
                    own_pid.as_pid_t(),
                    &mut statusv,
                    WNOHANG | WUNTRACED | WCONTINUED,
                )
            };
            if pid == 0 {
                continue;
            }
            let pid = Pid::new(pid);
            assert_eq!(
                pid, own_pid,
                "waitpid() of one process answers that process or none"
            );

            // The process has stopped or exited! Update its status.
            let status = ProcStatus::from_waitpid(statusv);
            handle_child_status(j, proc, status);
            if status.stopped() {
                j.group().set_is_foreground(false);
            }
            if status.continued() {
                j.flags_mut().notified_of_stop = false;
            }
            if status.normal_exited() || status.signal_exited() {
                flogf!(
                    proc_reap_external,
                    "Reaped external process '%s' (pid %d, status %d)",
                    proc.argv0().unwrap_or(L!("")),
                    pid,
                    proc.status().status_value()
                );

                block_io.map(bufferfill_read_finished_process_output);
            } else {
                assert!(
                    status.stopped() || status.continued(),
                    "waitpid() answers an exit, an end by a signal, a stop or a continuation"
                );
                flogf!(
                    proc_reap_external,
                    "External process '%s' (pid %d, %s)",
                    proc.argv0().unwrap_or(L!("")),
                    own_pid,
                    if proc.status().stopped() {
                        "stopped"
                    } else {
                        "continued"
                    }
                );
            }
        }
    }

    // We are done reaping pids.
    reap_internal_processes(parser, &reapgens);

    // Remove any zombies.
    reap_disowned_pids();
}

/// Marks the internal processes that exited since the generations `reapgens` with their status.
fn reap_internal_processes(parser: &Parser, reapgens: &GenerationsList) {
    for j in parser.jobs() {
        for proc in &j.processes {
            // Does this proc have an internal process that is reapable?
            if proc.internal_proc.borrow().is_none() || !j.can_reap(proc) {
                continue;
            }
            // Always update the signal hup/int gen.
            let mut procgens = proc.gens.get();
            procgens.sighupintterm = reapgens.sighupintterm;
            let got_new_internal_exit = procgens.internal_exit != reapgens.internal_exit;
            if got_new_internal_exit {
                procgens.internal_exit = reapgens.internal_exit;
            }
            proc.gens.set(procgens);

            // Nothing to do if we did not get a new internal exit.
            if !got_new_internal_exit {
                continue;
            }

            // Keep the borrow so we don't keep borrowing again and again below.
            let borrow = proc.internal_proc.borrow();
            // Has the process exited?
            let Some(internal_proc) = borrow.as_ref().filter(|internal| internal.exited()) else {
                continue;
            };

            // The process gets the status from its internal proc.
            let status = internal_proc.get_status();
            handle_child_status(j, proc, status);
            flogf!(
                proc_reap_internal,
                "Reaped internal process '%s' (id %u, status %d)",
                proc.argv0().unwrap_or(L!("")),
                internal_proc.get_id(),
                proc.status().status_value(),
            );
        }
    }
}

fn bufferfill_read_finished_process_output(block_io: &IoChain) {
    let Some(stdout) = block_io.io_for_fd(STDOUT_FILENO) else {
        return;
    };
    let Some(stdout) = stdout.as_bufferfill() else {
        return;
    };
    stdout.read_all_available();
}

/// Generate `process_exit` events for any completed processes in `j`.
fn generate_process_exit_events(j: &Job, out_evts: &mut Vec<Event>) {
    // Historically we have avoided generating events for foreground jobs from event handlers, as an
    // event handler may itself produce a new event.
    if !j.from_event_handler() || !j.is_foreground() {
        for p in j.external_procs() {
            if let Some(pid) = p.pid()
                && p.is_completed()
                && !p.posted_proc_exit.load()
            {
                p.posted_proc_exit.store(true);
                out_evts.push(Event::process_exit(pid, p.status().status_value()));
            }
        }
    }
}

/// Given a job that has completed, generate `job_exit` and `caller_exit` events.
fn generate_job_exit_events(j: &Job, out_evts: &mut Vec<Event>) {
    // Generate proc and job exit events, except for foreground jobs originating in event handlers.
    if (!j.from_event_handler() || !j.is_foreground())
        && j.posts_job_exit_events()
        && let Some(last_pid) = j.last_pid()
    {
        out_evts.push(Event::job_exit(last_pid, j.internal_job_id));
    }
    // Generate caller_exit events.
    out_evts.push(Event::caller_exit(j.internal_job_id, j.job_id()));
}

/// Return whether to emit a `fish_job_summary` call for a process.
fn proc_wants_summary(j: &Job, p: &Process) -> bool {
    // Are we completed with a pid?
    if !p.is_completed() || !p.has_pid() {
        return false;
    }

    // Did we die due to a signal other than SIGPIPE?
    let s = p.status();
    if !s.signal_exited() || s.signal_code() == SIGPIPE {
        return false;
    }

    // Does the job want to suppress notifications?
    // Note we always report crashes.
    if j.skip_notification() && !CRASHSIGNALS.contains(&s.signal_code()) {
        return false;
    }

    true
}

/// Return whether to emit a `fish_job_summary` call for a job as a whole. We may also emit this for
/// its individual processes.
fn job_wants_summary(j: &Job) -> bool {
    // Do we just skip notifications?
    if j.skip_notification() {
        return false;
    }

    // Do we have a single process which will also report? If so then that suffices for us.
    if j.processes.len() == 1 && proc_wants_summary(j, &j.processes[0]) {
        return false;
    }

    // Are we foreground?
    // The idea here is to not print status messages for jobs that execute in the foreground (i.e.
    // without & and without being `bg`).
    if j.is_foreground() {
        return false;
    }

    true
}

/// Return whether we want to emit a `fish_job_summary` call for a job or any of its processes.
fn job_or_proc_wants_summary(j: &Job) -> bool {
    job_wants_summary(j) || j.processes.iter().any(|p| proc_wants_summary(j, p))
}

/// Invoke the `fish_job_summary` function by executing the given command.
fn call_job_summary(parser: &mut Parser, cmd: &wstr) {
    let event = Event::generic(L!("fish_job_summary").to_owned());
    let b = parser.push_block(Block::event_block(event));
    let saved_status = parser.last_statuses();
    parser.eval(cmd, &IoChain::new());
    parser.set_last_statuses(saved_status);
    parser.pop_block(b);
}

/// Return a command which invokes `fish_job_summary`.
/// The process may be none, in which case it represents the entire job.
/// Note this implements the arguments which `fish_job_summary` expects.
fn summary_command(j: &Job, p: Option<&Process>) -> WString {
    let mut buffer = L!("fish_job_summary").to_owned();

    // Job id.
    buffer += &sprintf!(" %s", j.job_id().to_wstring())[..];

    // 1 if foreground, 0 if background.
    buffer += &sprintf!(" %d", i32::from(j.is_foreground()))[..];

    // Command.
    buffer.push(' ');
    buffer += &escape(&j.command_str)[..];

    match p {
        None => {
            // No process, we are summarising the whole job.
            buffer += if j.is_stopped() {
                L!(" STOPPED")
            } else {
                L!(" ENDED")
            };
        }
        Some(p) => {
            // We are summarising a process which exited with a signal.
            // Arguments are the signal name and description.
            let sig = RawSignal::new(p.status().signal_code());
            buffer.push(' ');
            buffer += &escape(sig.name())[..];

            buffer.push(' ');
            buffer += &escape(sig.desc())[..];

            // If we have multiple processes, we also append the pid and argv.
            if j.external_procs().count() > 1 {
                // I don't think it's safe to blindly unwrap here because even though we exited with
                // a signal, the job could have contained a fish function?
                let pid = p.pid().map_or("-".to_owned(), |p| p.to_string());
                buffer += &sprintf!(" %s", pid)[..];

                buffer.push(' ');
                buffer += &escape(p.argv0().unwrap_or(L!("")))[..];
            }
        }
    }
    buffer
}

/// Summarise a list of jobs, by emitting calls to `fish_job_summary`.
/// Note the given list must NOT be the parser's own job list, since the call to `fish_job_summary`
/// could modify it.
fn summarise_jobs(parser: &mut Parser, jobs: &[Rc<Job>]) -> bool {
    if jobs.is_empty() {
        return false;
    }

    for j in jobs {
        if j.is_stopped() {
            call_job_summary(parser, &summary_command(j, None));
        } else {
            // Completed job.
            for p in &j.processes {
                if proc_wants_summary(j, p) {
                    call_job_summary(parser, &summary_command(j, Some(p)));
                }
            }

            // Overall status for the job.
            if job_wants_summary(j) {
                call_job_summary(parser, &summary_command(j, None));
            }
        }
    }
    true
}

/// Remove all disowned jobs whose job chain is fully constructed (that is, do not erase disowned
/// jobs that still have an in-flight parent job). Note we never print statuses for such jobs.
fn remove_disowned_jobs(jobs: &mut Vec<Rc<Job>>) {
    jobs.retain(|j| !j.flags().disown_requested || !j.is_constructed());
}

/// Given that a job has completed, check if it may be wait'ed on; if so add it to the wait handle
/// store. Then mark all wait handles as complete.
fn save_wait_handle_for_completed_job(job: &Job, store: &mut WaitHandleStore) {
    assert!(job.is_completed(), "Job not completed");
    // Are we a background job?
    if !job.is_foreground() {
        for proc in &job.processes {
            if let Some(wh) = proc.make_wait_handle(job.internal_job_id) {
                store.add(wh);
            }
        }
    }

    // Mark all wait handles as complete (but don't create just for this).
    for proc in &job.processes {
        if let Some(wh) = proc.wait_handle() {
            wh.set_status_and_complete(proc.status().status_value());
        }
    }
}

/// Remove completed jobs from the job list, printing status messages as appropriate.
/// Return whether something was printed.
fn process_clean_after_marking(parser: &mut Parser, interactive: bool) -> bool {
    // This function may fire an event handler, we do not want to call ourselves recursively (to
    // avoid infinite recursion).
    if parser.scope().is_cleaning_procs {
        return false;
    }

    let _cleaning = parser.push_scope(|s| s.is_cleaning_procs = true);

    // Remove all disowned jobs.
    remove_disowned_jobs(parser.jobs_mut());

    // Accumulate exit events into a new list, which we fire after the list manipulation is
    // complete.
    let mut exit_events = vec![];

    // Defer processing under-construction jobs or jobs that want a message when we are not
    // interactive.
    let should_process_job = |j: &Job| {
        // Do not attempt to process jobs which are not yet constructed.
        // Do not attempt to process jobs that need to print a status message,
        // unless we are interactive, in which case printing is OK.
        j.is_constructed() && (interactive || !job_or_proc_wants_summary(j))
    };

    // The list of jobs to summarise. Some of these jobs are completed and are removed from the
    // parser's job list, others are stopped and remain in the list.
    let mut jobs_to_summarise = vec![];

    // Handle stopped jobs. These stay in our list.
    for j in parser.jobs() {
        if j.is_stopped()
            && !j.flags().notified_of_stop
            && should_process_job(j)
            && job_wants_summary(j)
        {
            j.flags_mut().notified_of_stop = true;
            jobs_to_summarise.push(j.clone());
        }
    }

    // Generate process_exit events for finished processes.
    for j in parser.jobs() {
        generate_process_exit_events(j, &mut exit_events);
    }

    // Remove completed, processable jobs from our job list.
    let mut completed_jobs = vec![];
    parser.jobs_mut().retain(|j| {
        if !should_process_job(j) || !j.is_completed() {
            return true;
        }
        // We are committed to removing this job.
        // Remember it for summary later, generate exit events, maybe save its wait handle if it
        // finished in the background.
        if job_or_proc_wants_summary(j) {
            jobs_to_summarise.push(j.clone());
        }
        generate_job_exit_events(j, &mut exit_events);
        completed_jobs.push(j.clone());
        false
    });
    for j in completed_jobs {
        save_wait_handle_for_completed_job(&j, parser.mut_wait_handles());
    }

    // Emit calls to fish_job_summary.
    let printed = summarise_jobs(parser, &jobs_to_summarise);

    // Post pending exit events.
    for evt in exit_events {
        event::fire(parser, evt);
    }

    if printed {
        flush_standard_streams();
    }

    printed
}

/// Check for /proc/self/stat to see if we are running with Linux-style procfs.
pub static HAVE_PROC_STAT: LazyLock<bool> =
    LazyLock::new(|| fs::metadata("/proc/self/stat").is_ok());

/// The signals that signify crashes to us.
const CRASHSIGNALS: [libc::c_int; 6] = [SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGSEGV, SIGSYS];

#[cfg(test)]
mod tests {
    use super::{
        InternalProc, Job, JobControl, JobProperties, Pid, ProcStatus, Process, UnknownJobControl,
        clock_ticks_to_seconds, summary_command,
    };
    use crate::job_group::JobGroup;
    use crate::prelude::*;
    use crate::signal::RawSignal;

    /// A job of processes that ended with `statuses`, none where a process left no status.
    fn job_of(statuses: &[Option<i32>]) -> Job {
        let mut job = Job::new(JobProperties::default(), L!("a | b | c").to_owned());
        job.processes = statuses
            .iter()
            .map(|status| {
                let process = Process::new();
                process.status.set(match status {
                    Some(code) => ProcStatus::from_exit_code(*code),
                    None => ProcStatus::empty(),
                });
                process
            })
            .collect();
        job
    }

    /// Verifies: REQ-SHELL-318. Technique: partition. Oracle: POSIX `wait` (the status macros)
    /// and fish 4.10.0's language documentation (`$status` is 128 plus the signal's number where
    /// a signal ended or stopped the process).
    ///
    /// A status made from an exit code, a signal or a stop answers `$status` as the language
    /// says.
    #[test]
    fn a_status_answers_its_exit_code_or_128_plus_its_signal() {
        let exited = ProcStatus::from_exit_code(3);
        assert!(exited.normal_exited());
        assert!(!exited.signal_exited());
        assert_eq!(exited.exit_code(), 3);
        assert_eq!(exited.status_value(), 3);
        assert!(!exited.is_success());
        assert!(ProcStatus::from_exit_code(0).is_success());

        let signalled = ProcStatus::from_signal(RawSignal::new(libc::SIGINT));
        assert!(signalled.signal_exited());
        assert_eq!(signalled.signal_code(), libc::SIGINT);
        assert_eq!(signalled.status_value(), 128 + libc::SIGINT);

        let stopped = ProcStatus::from_waitpid((libc::SIGTSTP << 8) | 0x7f);
        assert!(stopped.stopped());
        assert!(!stopped.continued());
        assert_eq!(stopped.stop_signal(), libc::SIGTSTP);
        assert_eq!(stopped.status_value(), 128 + libc::SIGTSTP);

        let empty = ProcStatus::empty();
        assert!(empty.is_empty());
        assert!(!exited.is_empty());
    }

    /// Verifies: REQ-SHELL-318. Technique: decision-table. Oracle: fish 4.10.0's language
    /// documentation (`$pipestatus`, and `not` negating the job's status).
    ///
    /// A process without a status takes its predecessor's in `$pipestatus`, the job's status is
    /// its last process's, and `not` negates it.
    #[test]
    fn a_job_s_statuses_fill_a_gap_from_the_left_and_negate_under_not() {
        let job = job_of(&[Some(1), None, Some(0)]);
        let statuses = job.statuses().unwrap();
        assert_eq!(statuses.pipestatus, [1, 1, 0]);
        assert_eq!(statuses.status, 0);
        assert_eq!(statuses.kill_signal, None);

        job.flags_mut().negate = true;
        assert_eq!(job.statuses().unwrap().status, 1);
        let failing = job_of(&[Some(4)]);
        failing.flags_mut().negate = true;
        assert_eq!(failing.statuses().unwrap().status, 0);

        assert!(job_of(&[None, None]).statuses().is_none());
    }

    /// Verifies: REQ-SHELL-123, REQ-SHELL-130. Technique: partition. Oracle: `status`'s
    /// documentation (the modes `full`, `interactive` and `none`).
    ///
    /// The three words of the job control modes are read as their modes, and any other is
    /// refused.
    #[test]
    fn the_job_control_words_are_read_as_their_modes_and_any_other_refused() {
        assert_eq!(JobControl::try_from(L!("full")), Ok(JobControl::All));
        assert_eq!(
            JobControl::try_from(L!("interactive")),
            Ok(JobControl::Interactive)
        );
        assert_eq!(JobControl::try_from(L!("none")), Ok(JobControl::None));
        assert_eq!(JobControl::try_from(L!("all")), Err(UnknownJobControl));
    }

    /// Verifies: REQ-SHELL-442. Technique: partition. Oracle: invariant (a process ID is a
    /// positive `pid_t`, the same through every form the system's calls take).
    ///
    /// A process ID keeps its number through `pid_t`, nix's form and its text.
    #[test]
    fn a_pid_keeps_its_number_through_every_form_it_takes() {
        let pid = Pid::new(4242);
        assert_eq!(pid.get(), 4242);
        assert_eq!(pid.as_pid_t(), 4242);
        assert_eq!(pid.to_string(), "4242");
        assert_eq!(Pid::from_nullable_pid_unchecked(pid.as_nullable_pid()), pid);
    }

    /// Verifies: REQ-SHELL-471. Technique: partition. Oracle: the requirement.
    ///
    /// A job is previewed by its first command's name and an ellipsis, `null...` without one,
    /// and by nothing without processes.
    #[test]
    fn a_job_is_previewed_by_its_first_command_s_name() {
        let mut job = job_of(&[Some(0)]);
        assert_eq!(job.preview(), "null...");
        job.processes[0].argv = vec![L!("echo").to_owned()];
        assert_eq!(job.preview(), "echo...");
        job.processes = Box::default();
        assert_eq!(job.preview(), "");
    }

    /// Verifies: REQ-SHELL-487. Technique: partition. Oracle: the adopted
    /// `share/functions/fish_job_summary.fish` (its arguments: the job's ID, 1 in the foreground
    /// and 0 in the background, the command line, `STOPPED`, `ENDED` or the signal's name and
    /// description, and the process's pid and name where the job has several).
    ///
    /// A job's summary names its ID, its place and its command line, then how it ended or
    /// stopped, or the signal that ended a process, with the process's pid and name where more
    /// than one external process ran.
    #[test]
    fn a_job_s_summary_hands_fish_job_summary_its_id_place_command_and_end() {
        let mut job = job_of(&[Some(0), Some(0)]);
        job.group = Some(JobGroup::create(job.command_str.clone(), false));
        assert_eq!(
            summary_command(&job, None),
            "fish_job_summary -1 0 'a | b | c' ENDED"
        );
        job.processes[0].stopped.store(true);
        job.processes[1].completed.store(true);
        assert_eq!(
            summary_command(&job, None),
            "fish_job_summary -1 0 'a | b | c' STOPPED"
        );

        let interrupted = &job.processes[1];
        interrupted
            .status
            .set(ProcStatus::from_signal(RawSignal::new(libc::SIGINT)));
        let alone = summary_command(&job, Some(interrupted));
        assert_eq!(
            alone,
            "fish_job_summary -1 0 'a | b | c' SIGINT 'Quit request from job control (^C)'"
        );

        for (number, process) in job.processes.iter_mut().enumerate() {
            process.set_pid(Pid::new(
                100 + i32::try_from(number).expect("two processes"),
            ));
        }
        job.processes[1].argv = vec![L!("b").to_owned()];
        assert_eq!(
            summary_command(&job, Some(&job.processes[1])),
            "fish_job_summary -1 0 'a | b | c' SIGINT 'Quit request from job control (^C)' 101 b"
        );
        job.processes[1].argv.clear();
        assert!(summary_command(&job, Some(&job.processes[1])).ends_with(" 101 ''"));
    }

    /// Verifies: REQ-SHELL-318. Technique: partition. Oracle: POSIX `wait` (a continued
    /// process, `WIFCONTINUED`, has neither exited, nor been ended or stopped by a signal).
    ///
    /// A continuation read as `$status` is a programming error, which panics.
    #[test]
    #[should_panic(
        expected = "a status taken for $status is an exit, an end by a signal or a stop"
    )]
    fn a_continuation_read_as_a_status_panics() {
        let continued = ProcStatus::from_waitpid(0xffff);
        assert!(continued.continued());
        _ = continued.status_value();
    }

    /// Verifies: REQ-SHELL-442. Technique: boundary. Oracle: POSIX (a process ID is positive).
    ///
    /// A pid of zero names no one process, a programming error, which panics.
    #[test]
    #[should_panic(expected = "a process ID is above zero: 0")]
    fn a_pid_of_zero_panics() {
        _ = Pid::new(0);
    }

    /// Verifies: REQ-SHELL-215. Technique: state-transition. Oracle: invariant (an internal
    /// process's status exists once it exited).
    ///
    /// Reading the status of an internal process that has not exited panics.
    #[test]
    #[should_panic(expected = "an internal process's status is read once it exited")]
    fn an_internal_process_s_status_read_before_it_exits_panics() {
        let running = InternalProc::new();
        assert!(!running.exited());
        _ = running.get_status();
    }

    /// Verifies: REQ-SHELL-442. Technique: state-transition. Oracle: invariant (the parser
    /// gives a job its group before it runs).
    ///
    /// Asking a job without a group for its group panics.
    #[test]
    #[should_panic(expected = "a job is given its group before it runs")]
    fn a_job_without_a_group_asked_for_it_panics() {
        _ = job_of(&[]).group();
    }

    /// Verifies: REQ-SHELL-211. Technique: partition. Oracle: invariant (seconds are ticks over
    /// the system's ticks a second, so twice the ticks are twice the seconds).
    ///
    /// Processor time in ticks is read as seconds in proportion to the ticks.
    #[test]
    fn clock_ticks_are_read_as_seconds_in_proportion() {
        let one = clock_ticks_to_seconds(100);
        assert!(one > 0.0);
        assert_eq!(clock_ticks_to_seconds(200).to_bits(), (one * 2.0).to_bits());
        assert_eq!(clock_ticks_to_seconds(0).to_bits(), 0.0_f64.to_bits());
    }
}
