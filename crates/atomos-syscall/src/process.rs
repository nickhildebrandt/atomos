// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `process` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! A process: its IDs, the signals it sends, the children it waits for, its
//! limits, its mask of permissions, its session, its root, and the program
//! it becomes.

use std::ffi::CStr;
use std::os::fd::{AsFd, OwnedFd, RawFd};

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal, WaitIdOptions};
use bitflags::bitflags;

use crate::fs::Mode;
use crate::path::Argument;
use crate::raw;

/// A user's ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uid(u32);

impl Uid {
    /// The user of an ID the kernel said.
    pub(crate) const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The ID itself.
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        self.0
    }

    /// Whether it is root's, nought.
    #[must_use]
    pub const fn is_root(self) -> bool {
        self.0 == 0
    }
}

/// A group's ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Gid(u32);

impl Gid {
    /// The group of an ID the kernel said.
    pub(crate) const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The ID itself.
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        self.0
    }
}

bitflags! {
    /// `PIDFD_*`: how [`pidfd_open`] opens a process.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct PidfdFlags: u32 {
        /// `PIDFD_NONBLOCK`: a wait on it does not block.
        const NONBLOCK = libc::PIDFD_NONBLOCK;
    }
}

/// How a child ended, as [`waitid_pidfd`] says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChildStatus {
    /// It exited with this code (`CLD_EXITED`).
    Exited(i32),
    /// A signal ended it (`CLD_KILLED`).
    Killed(Signal),
    /// A signal ended it, and the kernel dumped its memory (`CLD_DUMPED`).
    Dumped(Signal),
}

/// A resource a process's use of is limited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    /// `RLIMIT_NOFILE`: the descriptors it may have open.
    Nofile,
    /// `RLIMIT_AS`: the bytes of its address space.
    AddressSpace,
    /// `RLIMIT_FSIZE`: the bytes it may make a file grow to; one written
    /// beyond them ends it with [`Signal::XFSZ`].
    FileSize,
    /// `RLIMIT_CORE`: the bytes of a dump of its memory; nought for none.
    Core,
    /// `RLIMIT_CPU`: the seconds of processor time it may use; the soft
    /// limit reached sends `SIGXCPU`, the hard one [`Signal::KILL`].
    ProcessorTime,
}

impl Resource {
    /// The C library's number of the resource.
    const fn raw(self) -> libc::__rlimit_resource_t {
        match self {
            Self::Nofile => libc::RLIMIT_NOFILE,
            Self::AddressSpace => libc::RLIMIT_AS,
            Self::FileSize => libc::RLIMIT_FSIZE,
            Self::Core => libc::RLIMIT_CORE,
            Self::ProcessorTime => libc::RLIMIT_CPU,
        }
    }
}

/// A limit, `struct rlimit`: `None` for none (`RLIM_INFINITY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rlimit {
    /// The soft limit, the one enforced.
    pub current: Option<u64>,
    /// The hard limit, the most the soft one may be raised to.
    pub maximum: Option<u64>,
}

impl Rlimit {
    /// The limit as the call reads it.
    fn raw(self) -> libc::rlimit64 {
        libc::rlimit64 {
            rlim_cur: self.current.unwrap_or(libc::RLIM64_INFINITY),
            rlim_max: self.maximum.unwrap_or(libc::RLIM64_INFINITY),
        }
    }

    /// The limit the call wrote.
    fn of(raw: libc::rlimit64) -> Self {
        let limit = |value| (value != libc::RLIM64_INFINITY).then_some(value);
        Self {
            current: limit(raw.rlim_cur),
            maximum: limit(raw.rlim_max),
        }
    }
}

/// `getuid(2)`: the process's real user.
#[must_use]
pub fn getuid() -> Uid {
    Uid(raw::process::getuid())
}

/// `geteuid(2)`: the process's effective user, the one access is checked
/// for.
#[must_use]
pub fn geteuid() -> Uid {
    Uid(raw::process::geteuid())
}

/// `getgid(2)`: the process's real group.
#[must_use]
pub fn getgid() -> Gid {
    Gid(raw::process::getgid())
}

/// `getegid(2)`: the process's effective group.
#[must_use]
pub fn getegid() -> Gid {
    Gid(raw::process::getegid())
}

/// `pidfd_open(2)`: a descriptor of a process, which names it for as long
/// as it is open, whatever reuses its ID.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for no such process.
pub fn pidfd_open(pid: Pid, flags: PidfdFlags) -> Result<OwnedFd, Errno> {
    raw::process::pidfd_open(pid.as_raw_nonzero().get(), flags.bits())
}

/// Whether the process a descriptor names has ended, reaped or not: a
/// pidfd is ready to read once it has (`pidfd_open(2)`), asked without
/// waiting. A process a check found in its place is only still there where
/// it has not: R22.35 asks it after the check.
///
/// # Errors
///
/// What the kernel answered to `ppoll(2)`, which it answers for no
/// descriptor of a pidfd.
pub fn pidfd_ended(process: impl AsFd) -> Result<bool, Errno> {
    let now = crate::time::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut asked = [crate::event::PollFd::new(
        &process,
        crate::event::PollFlags::IN,
    )];
    crate::event::poll(&mut asked, Some(&now)).map(|ready| ready > 0)
}

/// `getpid(2)`: this process's ID.
///
/// # Errors
///
/// [`Errno::INVAL`] for an ID no process has, which the kernel never
/// answers and no `Pid` holds.
pub fn getpid() -> Result<Pid, Errno> {
    Pid::from_raw(raw::process::getpid()).ok_or(Errno::INVAL)
}

/// `pidfd_getfd(2)`: a descriptor of this process's own of the file the
/// process `process` names has open as `target`, close-on-exec. A number
/// nobody owns as an `OwnedFd` -- one a C library hands out -- becomes an
/// owned copy this way without being taken over: the kernel looks it up.
///
/// # Errors
///
/// What the kernel answered: [`Errno::BADF`] for a number the process has
/// not open, [`Errno::PERM`] for a process this one may not trace.
pub fn pidfd_getfd(process: impl AsFd, target: RawFd) -> Result<OwnedFd, Errno> {
    raw::process::pidfd_getfd(process.as_fd(), target)
}

/// `pidfd_send_signal(2)`: `signal` sent to the process a descriptor names.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for one that has ended.
pub fn pidfd_send_signal(process: impl AsFd, signal: Signal) -> Result<(), Errno> {
    raw::process::pidfd_send_signal(process.as_fd(), signal.as_raw())
}

/// `waitid(2)` for the child a pidfd names (`P_PIDFD`): how it ended, or
/// `None` where it has not and `options` holds [`WaitIdOptions::NOHANG`].
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal came first;
/// [`Errno::CHILD`] for a process that is not this one's child, or one
/// already waited for. [`Errno::INVAL`] for a status the kernel never says.
pub fn waitid_pidfd(
    process: impl AsFd,
    options: WaitIdOptions,
) -> Result<Option<ChildStatus>, Errno> {
    let waited = raw::process::waitid_pidfd(process.as_fd(), options.bits().cast_signed())?;
    if waited.pid == 0 {
        return Ok(None);
    }
    ended(waited.code, waited.status).map(Some)
}

/// `waitid(2)` for the child a pidfd names (`P_PIDFD`) with `WSTOPPED`,
/// `WEXITED` and `WNOWAIT`: once it is stopped, the signal that stopped it;
/// `None` where it has ended. Either is left to be waited for again -- an
/// end above all, by [`waitid_pidfd`] -- so that a caller that only looks
/// at a stopped child takes nothing from the one that reaps it. A stopped
/// process runs no instruction of its own until it is continued or killed,
/// so that nothing it does changes what it holds while that is read.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal came first;
/// [`Errno::CHILD`] for a process that is not this one's child, or one
/// already reaped. [`Errno::INVAL`] for a status the kernel never says.
pub fn waitid_pidfd_stopped(process: impl AsFd) -> Result<Option<Signal>, Errno> {
    let waited = raw::process::waitid_pidfd(
        process.as_fd(),
        libc::WSTOPPED | libc::WEXITED | libc::WNOWAIT,
    )?;
    stopped(waited.code, waited.status)
}

/// What a wait for a stop or an end says, by the `si_code` and `si_status`
/// of the wait: the signal of a stop; `None` for an end; a continuation,
/// which a wait without `WCONTINUED` is never told of, or a trap, which
/// only a tracer is told of, is [`Errno::INVAL`].
fn stopped(code: i32, status: i32) -> Result<Option<Signal>, Errno> {
    match code {
        libc::CLD_STOPPED => Ok(Some(Signal::from_raw(status))),
        libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED => Ok(None),
        _ => Err(Errno::INVAL),
    }
}

/// How a child ended, by the `si_code` and `si_status` of its wait: a
/// code for a stop or a continuation -- which a wait for an end never
/// gives -- is [`Errno::INVAL`].
fn ended(code: i32, status: i32) -> Result<ChildStatus, Errno> {
    match code {
        libc::CLD_EXITED => Ok(ChildStatus::Exited(status)),
        libc::CLD_KILLED => Ok(ChildStatus::Killed(Signal::from_raw(status))),
        libc::CLD_DUMPED => Ok(ChildStatus::Dumped(Signal::from_raw(status))),
        _ => Err(Errno::INVAL),
    }
}

/// `prctl(PR_GET_DUMPABLE)`: whether the process may be dumped, and traced
/// by another of its user.
///
/// # Errors
///
/// What the kernel answered, which for this question is nothing it is known
/// to answer.
pub fn dumpable() -> Result<bool, Errno> {
    raw::thread::prctl(libc::PR_GET_DUMPABLE, 0).map(|set| set == 1)
}

/// `prctl(PR_SET_DUMPABLE)`: whether the process may be dumped, and traced
/// by another of its user. Not dumpable, no core of its memory is written,
/// no other process of its user may trace it or read its memory, and its
/// `/proc/<pid>` is root's. Executing a program sets it again.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_dumpable(dumpable: bool) -> Result<(), Errno> {
    raw::thread::prctl(libc::PR_SET_DUMPABLE, u64::from(dumpable)).map(drop)
}

/// `umask(2)`: the mask of the permissions new files are made without set;
/// the one before.
#[must_use = "the mask before is what a caller puts back"]
pub fn umask(mask: Mode) -> Mode {
    Mode::from_raw_mode(atomos_syscall_process::process::umask(mask.bits()))
}

/// `pivot_root(2)`: `new` made the root of the mount namespace, the old one
/// put at `old`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_SYS_ADMIN`.
pub fn pivot_root(new: impl Argument, old: impl Argument) -> Result<(), Errno> {
    new.with_c_str(|new| old.with_c_str(|old| raw::process::pivot_root(new, old)))
}

/// `setsid(2)`: a session of the process's own, with no terminal; its ID.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for a group leader;
/// [`Errno::INVAL`] for an ID no process has, which the kernel never
/// answers and no `Pid` holds.
pub fn setsid() -> Result<Pid, Errno> {
    raw::process::setsid().and_then(|pid| Pid::from_raw(pid).ok_or(Errno::INVAL))
}

/// `getrlimit(2)`: the process's limit of `resource`.
///
/// # Errors
///
/// What the kernel answered -- for a resource it knows and this process's
/// own limit, nothing it is known to answer; said rather than taken for
/// no limit.
pub fn getrlimit(resource: Resource) -> Result<Rlimit, Errno> {
    raw::process::prlimit(0, resource.raw(), None).map(Rlimit::of)
}

/// `setrlimit(2)`: the process's limit of `resource` set.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for a hard limit raised
/// without `CAP_SYS_RESOURCE`, [`Errno::INVAL`] for a soft one above it.
pub fn setrlimit(resource: Resource, limit: Rlimit) -> Result<(), Errno> {
    raw::process::prlimit(0, resource.raw(), Some(&limit.raw())).map(drop)
}

/// `prlimit(2)`: a process's limit of `resource` set -- this process's for
/// `None` -- and the one before.
///
/// # Errors
///
/// What the kernel answered.
pub fn prlimit(pid: Option<Pid>, resource: Resource, limit: Rlimit) -> Result<Rlimit, Errno> {
    let pid = pid.map_or(0, |pid| pid.as_raw_nonzero().get());
    raw::process::prlimit(pid, resource.raw(), Some(&limit.raw())).map(Rlimit::of)
}

/// `chdir(2)`: the working directory changed.
///
/// # Errors
///
/// What the kernel answered.
pub fn chdir(path: impl Argument) -> Result<(), Errno> {
    path.with_c_str(raw::fs::chdir)
}

/// `chroot(2)`: the process's root changed. The working directory is left
/// where it was: a caller moves it inside the new root (`chdir("/")`),
/// or the process can walk out of it.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_SYS_CHROOT`.
pub fn chroot(path: impl Argument) -> Result<(), Errno> {
    path.with_c_str(raw::fs::chroot)
}

/// `execv(3)`: this process becomes the program at `path`, its arguments
/// `arguments`, the first its name, its environment this one's. Returns only
/// where it could not, with why.
#[must_use]
pub fn execv(path: &CStr, arguments: &[&CStr]) -> Errno {
    raw::process::execv(path, arguments)
}

/// A set of signals (`sigset_t`), for [`block_signals`] and [`sigwait`].
#[derive(Clone, Copy)]
pub struct SignalSet(libc::sigset_t);

impl std::fmt::Debug for SignalSet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("SignalSet").finish_non_exhaustive()
    }
}

impl SignalSet {
    /// The set of `signals` (`sigemptyset(3)`, `sigaddset(3)`).
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] for a number that is no signal.
    pub fn of(signals: &[Signal]) -> Result<Self, Errno> {
        let numbers: Vec<i32> = signals.iter().map(|signal| signal.as_raw()).collect();
        raw::process::signal_set(&numbers).map(Self)
    }
}

/// `pthread_sigmask(3)` with `SIG_BLOCK`: `set`'s signals blocked in the
/// calling thread and in every thread it starts after, so that they wait
/// for a [`sigwait`] instead of ending the process. A program blocks them
/// first, before it starts a thread.
///
/// # Errors
///
/// What the C library answered, which for a set made here is nothing.
pub fn block_signals(set: &SignalSet) -> Result<(), Errno> {
    raw::process::block(&set.0)
}

/// `sigwait(3)`: waits for one of `set`'s signals, blocked before, and
/// takes it.
///
/// # Errors
///
/// What the C library answered, which for a set made here is nothing.
pub fn sigwait(set: &SignalSet) -> Result<Signal, Errno> {
    raw::process::sigwait(&set.0).map(Signal::from_raw)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;
    use std::os::unix::process::ExitStatusExt as _;

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::{WaitId, WaitIdOptions, waitid};
    use atomos_testkit::run::watched;
    use atomos_testkit::timeout::Timeout;

    use super::{
        ChildStatus, Pid, PidfdFlags, Resource, Rlimit, Signal, SignalSet, pidfd_ended,
        waitid_pidfd, waitid_pidfd_stopped,
    };
    use crate::fs::Mode;
    use crate::raw::process::forked;
    use crate::spawn::pidfd_spawn;

    #[test]
    fn the_ids_are_the_process_s_own() {
        use std::os::unix::fs::MetadataExt as _;
        let ours = std::fs::metadata("/proc/self").expect("our own");
        assert_eq!(super::geteuid().as_raw(), ours.uid());
        assert_eq!(super::getegid().as_raw(), ours.gid());
        assert_eq!(super::getuid().as_raw(), ours.uid());
        assert_eq!(super::getgid().as_raw(), ours.gid());
        assert_eq!(super::geteuid().is_root(), ours.uid() == 0);
    }

    #[test]
    fn a_descriptor_of_this_process_is_copied_through_its_pidfd() {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(
            super::getpid().map(|pid| pid.as_raw_nonzero().get().cast_unsigned()),
            Ok(std::process::id())
        );
        let ourselves =
            super::pidfd_open(super::getpid().expect("our ID"), PidfdFlags::empty()).expect("ours");
        let directory = tempfile::tempdir().expect("a directory");
        let file = std::fs::File::create(directory.path().join("file")).expect("made");
        let copy =
            std::fs::File::from(super::pidfd_getfd(&ourselves, file.as_raw_fd()).expect("copied"));
        assert_ne!(copy.as_raw_fd(), file.as_raw_fd());
        assert_eq!(
            copy.metadata().expect("its file").ino(),
            file.metadata().expect("its file").ino()
        );
        assert!(
            crate::io::fcntl_getfd(&copy)
                .expect("its flags")
                .contains(crate::io::FdFlags::CLOEXEC)
        );
        // A number no process has open: above every limit of descriptors.
        assert_eq!(
            super::pidfd_getfd(&ourselves, i32::MAX).map(drop),
            Err(Errno::BADF)
        );
    }

    #[test]
    fn a_process_s_descriptor_signals_it_and_waits_for_its_end() {
        let mut child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let process = super::pidfd_open(pid, PidfdFlags::empty()).expect("opened");
        super::pidfd_send_signal(&process, Signal::KILL).expect("killed");
        // Waited for without reaping: the child stays for the standard
        // library's own wait.
        waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )
        .expect("ended");
        assert_eq!(child.wait().expect("waited").signal(), Some(libc::SIGKILL));
        assert_eq!(
            super::pidfd_send_signal(process.as_fd(), Signal::KILL),
            Err(Errno::SRCH)
        );
        assert_eq!(
            waitid(WaitId::Pid(pid), WaitIdOptions::EXITED),
            Err(Errno::CHILD)
        );
        assert_eq!(
            super::pidfd_open(pid, PidfdFlags::NONBLOCK).map(drop),
            Err(Errno::SRCH)
        );
    }

    #[test]
    fn the_mask_is_set_and_the_one_before_handed_back() {
        // In a child: the mask is the process's, and the test's threads
        // make files.
        let status = forked(|| {
            let before = super::umask(Mode::from_raw_mode(0o027));
            super::umask(before).as_raw_mode() == 0o027
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_session_of_its_own_is_had_once() {
        let status = forked(|| {
            let session = super::setsid();
            session.map(|pid| pid.as_raw_nonzero().get().cast_unsigned()) == Ok(std::process::id())
                && super::setsid() == Err(Errno::PERM)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_limit_is_read_lowered_and_raised_again() {
        let status = forked(|| {
            let limit = super::getrlimit(Resource::Nofile).expect("read");
            let lowered = Rlimit {
                current: Some(64),
                maximum: limit.maximum,
            };
            super::setrlimit(Resource::Nofile, lowered).is_ok()
                && super::getrlimit(Resource::Nofile).expect("read") == lowered
                && super::prlimit(None, Resource::Nofile, limit) == Ok(lowered)
                && super::getrlimit(Resource::Nofile).expect("read") == limit
                // A soft limit above the hard one is refused.
                && super::setrlimit(
                    Resource::Nofile,
                    Rlimit { current: None, maximum: limit.maximum },
                ) == Err(Errno::INVAL)
        });
        assert_eq!(status, 0);
        let child = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let limit = super::getrlimit(Resource::Nofile).expect("read");
        assert_eq!(
            super::prlimit(Some(pid), Resource::Nofile, limit).map(|_| ()),
            Ok(())
        );
        let mut child = child;
        child.kill().expect("killed");
        child.wait().expect("waited");
        assert_eq!(
            Rlimit::of(libc::rlimit64 {
                rlim_cur: libc::RLIM64_INFINITY,
                rlim_max: 7
            }),
            Rlimit {
                current: None,
                maximum: Some(7)
            }
        );
    }

    #[test]
    fn the_working_directory_is_changed_in_a_process_of_its_own() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().to_path_buf();
        let status = forked(|| {
            super::chdir(&path).is_ok()
                && std::env::current_dir().is_ok_and(|now| now == path)
                && super::chdir("/nonexistent/atomos") == Err(Errno::NOENT)
        });
        assert_eq!(status, 0);
    }

    /// `execv` runs a program with every argument of the vector it was handed,
    /// and says a program that is not there.
    ///
    /// Verifies: SC-9
    #[test]
    fn a_program_is_become_and_a_missing_one_said() {
        let status = forked(|| {
            let _ = super::execv(c"/bin/true", &[c"true"]);
            false
        });
        assert_eq!(status, 0, "/bin/true ran and ended well");
        let status = forked(|| {
            let _ = super::execv(c"/bin/sh", &[c"sh", c"-c", c"exit 7"]);
            false
        });
        assert_eq!(libc::WEXITSTATUS(status), 7, "its arguments reached it");
        assert_eq!(
            super::execv(c"/nonexistent/atomos", &[c"atomos"]),
            Errno::NOENT
        );
    }

    #[test]
    fn a_root_that_is_not_there_is_never_entered() {
        // Asked of this process, unprivileged or root alike: the path is
        // looked up first and is not there, so nothing changes. (Entering
        // one that is there is held in a namespace of the test's own, whose
        // child no longer sees where coverage is written.)
        assert_eq!(super::chroot("/nonexistent/atomos-root"), Err(Errno::NOENT));
        // pivot_root asks for the right to mount before it looks.
        let pivoted = super::pivot_root("/nonexistent/atomos-new", "/nonexistent/atomos-old");
        assert!(
            matches!(pivoted, Err(Errno::PERM | Errno::NOENT)),
            "{pivoted:?}"
        );
    }

    #[test]
    fn a_child_is_waited_for_by_its_pidfd_however_it_ended() {
        let exited =
            pidfd_spawn(c"/bin/sh", &[c"sh", c"-c", c"exit 7"], &[], &[]).expect("started");
        assert_eq!(
            waitid_pidfd(&exited, WaitIdOptions::EXITED),
            Ok(Some(ChildStatus::Exited(7)))
        );
        // Waited for once: it is no child any more.
        assert_eq!(
            waitid_pidfd(&exited, WaitIdOptions::EXITED),
            Err(Errno::CHILD)
        );
        let waiting = pidfd_spawn(c"/bin/sleep", &[c"sleep", c"60"], &[], &[]).expect("started");
        assert_eq!(
            waitid_pidfd(&waiting, WaitIdOptions::EXITED | WaitIdOptions::NOHANG),
            Ok(None)
        );
        super::pidfd_send_signal(&waiting, Signal::KILL).expect("killed");
        assert_eq!(
            waitid_pidfd(&waiting, WaitIdOptions::EXITED),
            Ok(Some(ChildStatus::Killed(Signal::KILL)))
        );
    }

    #[test]
    fn a_stopped_child_is_seen_by_its_pidfd_and_left_for_its_reaper() {
        let stopping =
            pidfd_spawn(c"/bin/sh", &[c"sh", c"-c", c"kill -STOP $$"], &[], &[]).expect("started");
        // Only looked at: the stop is said again, and the child has not
        // ended for a wait for its end. Read before the child is killed, so
        // that a failed assertion leaves no stopped process behind; the
        // first wait bounded, its child killed at the bound, which ends it.
        let said = [
            watched(stopping.as_fd(), Timeout::Start, || {
                waitid_pidfd_stopped(&stopping)
            })
            .expect("watched"),
            waitid_pidfd_stopped(&stopping),
        ];
        let running = waitid_pidfd(&stopping, WaitIdOptions::EXITED | WaitIdOptions::NOHANG);
        super::pidfd_send_signal(&stopping, Signal::KILL).expect("killed");
        assert_eq!(said, [Ok(Some(Signal::STOP)); 2]);
        assert_eq!(running, Ok(None));
        assert_eq!(
            waitid_pidfd(&stopping, WaitIdOptions::EXITED),
            Ok(Some(ChildStatus::Killed(Signal::KILL)))
        );
        // A child that ends without stopping: said as no stop, and its end
        // is still its reaper's to take.
        let ending =
            pidfd_spawn(c"/bin/sh", &[c"sh", c"-c", c"exit 5"], &[], &[]).expect("started");
        assert_eq!(
            watched(ending.as_fd(), Timeout::Start, || waitid_pidfd_stopped(
                &ending
            ))
            .expect("watched"),
            Ok(None)
        );
        assert_eq!(
            waitid_pidfd(&ending, WaitIdOptions::EXITED),
            Ok(Some(ChildStatus::Exited(5)))
        );
        assert_eq!(waitid_pidfd_stopped(&ending), Err(Errno::CHILD));
    }

    #[test]
    fn a_wait_for_a_stop_says_the_stop_s_signal_an_end_as_none_and_nothing_else() {
        use linux_raw_sys::general as kernel;
        assert_eq!(
            super::stopped(libc::CLD_STOPPED, libc::SIGTSTP),
            Ok(Some(Signal::from_raw(libc::SIGTSTP)))
        );
        for end in [libc::CLD_EXITED, libc::CLD_KILLED, libc::CLD_DUMPED] {
            assert_eq!(super::stopped(end, 9), Ok(None), "{end}");
        }
        // Neither is asked for: a continuation needs `WCONTINUED`, a trap a
        // tracer.
        assert_eq!(super::stopped(libc::CLD_CONTINUED, 18), Err(Errno::INVAL));
        assert_eq!(super::stopped(libc::CLD_TRAPPED, 5), Err(Errno::INVAL));
        // The C library's numbers are the kernel's.
        for (ours, theirs) in [
            (libc::WSTOPPED, kernel::WSTOPPED),
            (libc::WEXITED, kernel::WEXITED),
            (libc::WNOWAIT, kernel::WNOWAIT),
            (libc::CLD_EXITED, kernel::CLD_EXITED),
            (libc::CLD_KILLED, kernel::CLD_KILLED),
            (libc::CLD_DUMPED, kernel::CLD_DUMPED),
            (libc::CLD_TRAPPED, kernel::CLD_TRAPPED),
            (libc::CLD_STOPPED, kernel::CLD_STOPPED),
            (libc::CLD_CONTINUED, kernel::CLD_CONTINUED),
        ] {
            assert_eq!(ours.cast_unsigned(), theirs, "{ours}");
        }
    }

    #[test]
    fn a_signal_is_the_kernel_s_number_for_it() {
        use linux_raw_sys::general as kernel;
        assert_eq!(Signal::SYS.as_raw().cast_unsigned(), kernel::SIGSYS);
        assert_eq!(Signal::XFSZ.as_raw().cast_unsigned(), kernel::SIGXFSZ);
        assert_eq!(Signal::from_raw(libc::SIGKILL), Signal::KILL);
    }

    #[test]
    fn a_process_made_undumpable_says_so_and_its_proc_entry_is_root_s() {
        use linux_raw_sys::prctl as kernel;
        assert_eq!(
            libc::PR_GET_DUMPABLE.cast_unsigned(),
            kernel::PR_GET_DUMPABLE
        );
        assert_eq!(
            libc::PR_SET_DUMPABLE.cast_unsigned(),
            kernel::PR_SET_DUMPABLE
        );
        let status = forked(|| {
            super::dumpable() == Ok(true)
                && super::set_dumpable(false).is_ok()
                && super::dumpable() == Ok(false)
                // Its own /proc entry is root's now.
                && std::fs::metadata("/proc/self/fd").is_ok_and(|status| {
                    use std::os::unix::fs::MetadataExt as _;
                    status.uid() == 0
                })
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_wait_s_code_says_how_a_child_ended_and_a_stop_is_no_end() {
        // Every end the kernel says, without a dump needing to be written:
        // where a child is dumped is the machine's, its limit and its
        // `core_pattern`, not the test's.
        assert_eq!(
            super::ended(libc::CLD_EXITED, 3),
            Ok(ChildStatus::Exited(3))
        );
        assert_eq!(
            super::ended(libc::CLD_KILLED, libc::SIGKILL),
            Ok(ChildStatus::Killed(Signal::KILL))
        );
        assert_eq!(
            super::ended(libc::CLD_DUMPED, libc::SIGQUIT),
            Ok(ChildStatus::Dumped(Signal::from_raw(libc::SIGQUIT)))
        );
        assert_eq!(super::ended(libc::CLD_STOPPED, 19), Err(Errno::INVAL));
        assert_eq!(super::ended(libc::CLD_CONTINUED, 18), Err(Errno::INVAL));
    }

    #[test]
    fn the_limits_of_memory_a_file_a_dump_and_processor_time_are_lowered() {
        use linux_raw_sys::general as kernel;
        for (resource, number) in [
            (Resource::AddressSpace, kernel::RLIMIT_AS),
            (Resource::FileSize, kernel::RLIMIT_FSIZE),
            (Resource::Core, kernel::RLIMIT_CORE),
            (Resource::Nofile, kernel::RLIMIT_NOFILE),
            (Resource::ProcessorTime, kernel::RLIMIT_CPU),
        ] {
            assert_eq!(resource.raw(), number, "{resource:?}");
        }
        // A file's limit lowered, not to nought: an instrumented child
        // writes its coverage counters as it ends, and nought would end it
        // by `SIGXFSZ` there. atomos-confinement's breakers show nought.
        let status = forked(|| {
            [
                (Resource::AddressSpace, 1 << 40),
                (Resource::FileSize, 1 << 40),
                (Resource::Core, 0),
                (Resource::ProcessorTime, 3600),
            ]
            .into_iter()
            .all(|(resource, bytes)| {
                let limit = Rlimit {
                    current: Some(bytes),
                    maximum: Some(bytes),
                };
                super::setrlimit(resource, limit).is_ok() && super::getrlimit(resource) == Ok(limit)
            })
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_process_s_end_is_seen_through_its_pidfd_before_it_is_reaped() {
        let mut child = atomos_testkit::run::command("sleep")
            .arg("30")
            .spawn()
            .expect("a child");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let process = super::pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd");
        assert_eq!(pidfd_ended(&process), Ok(false), "a running process");
        child.kill().expect("killed");
        // Ended, and not yet reaped: the kernel still has it, as a zombie;
        // a minute at most.
        let ended = (0..6000).any(|_| {
            let ended = pidfd_ended(&process) == Ok(true);
            if !ended {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            ended
        });
        assert!(ended, "the end is seen");
        child.wait().expect("reaped");
        assert_eq!(pidfd_ended(&process), Ok(true), "a reaped process");
    }

    #[test]
    fn a_blocked_signal_waits_for_sigwait() {
        // In a child of its own, whose one thread blocks SIGTERM, signals
        // itself and takes the signal: the test process's other threads
        // never see it.
        let status = forked(|| {
            let set = SignalSet::of(&[Signal::TERM, Signal::INT]).expect("a set");
            super::block_signals(&set).expect("blocked");
            let pid = Pid::from_raw(std::process::id().cast_signed()).expect("ours");
            atomos_syscall_process::process::kill_process(pid, Signal::TERM).expect("signalled");
            super::sigwait(&set) == Ok(Signal::TERM)
        });
        assert_eq!(status, 0);
        assert_eq!(
            SignalSet::of(&[Signal::from_raw(0)]).map(drop),
            Err(Errno::INVAL),
            "0 is no signal"
        );
        assert_eq!(
            format!("{:?}", SignalSet::of(&[]).expect("empty")),
            "SignalSet { .. }"
        );
        assert_eq!(Signal::INT.as_raw(), libc::SIGINT);
    }
}
