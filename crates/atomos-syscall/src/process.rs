// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `process` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! A process: its IDs, the signals it sends, the children it waits for, its
//! limits, its mask of permissions, its session, its root, the program it
//! becomes, and the descriptors systemd passed it as it started.

use std::ffi::{CStr, OsStr};
use std::num::NonZeroI32;
use std::ops::Range;
use std::os::fd::{AsFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};

use bitflags::bitflags;

use crate::fs::Mode;
use crate::path::Argument;
use crate::{Errno, raw};

/// A process's ID: never nought.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(NonZeroI32);

impl Pid {
    /// The ID of `raw`, where it is one: positive.
    #[must_use]
    pub fn from_raw(raw: i32) -> Option<Self> {
        NonZeroI32::new(raw).filter(|raw| raw.get() > 0).map(Self)
    }

    /// The ID of a child the standard library started, as its `id()`
    /// says it; `None` for a number no process has (above `i32::MAX`), which
    /// as a `Pid` would name a process group, or every process.
    #[must_use]
    pub fn from_child(id: u32) -> Option<Self> {
        Self::from_raw(i32::try_from(id).ok()?)
    }

    /// The ID itself.
    #[must_use]
    pub const fn as_raw_nonzero(self) -> NonZeroI32 {
        self.0
    }
}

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

/// A signal, as signal(7) numbers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signal(i32);

impl Signal {
    /// `SIGKILL`: ended at once.
    pub const KILL: Self = Self(libc::SIGKILL);
    /// `SIGTERM`: asked to end.
    pub const TERM: Self = Self(libc::SIGTERM);
    /// `SIGSTOP`: stopped where it is, until `SIGCONT`; it cannot be
    /// caught.
    pub const STOP: Self = Self(libc::SIGSTOP);
    /// `SIGCONT`: a stopped process continued.
    pub const CONT: Self = Self(libc::SIGCONT);

    /// The number itself.
    #[must_use]
    pub const fn as_raw(self) -> i32 {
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

/// Which child [`waitid`] waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WaitId {
    /// `P_PID`: the one with this ID.
    Pid(Pid),
}

bitflags! {
    /// `W*`: what [`waitid`] waits for, and what it leaves.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct WaitIdOptions: u32 {
        /// `WEXITED`: a child that ended.
        const EXITED = libc::WEXITED as u32;
        /// `WNOWAIT`: left to be waited for again; the child stays a zombie
        /// until it is.
        const NOWAIT = libc::WNOWAIT as u32;
    }
}

/// A resource a process's use of is limited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    /// `RLIMIT_NOFILE`: the descriptors it may have open.
    Nofile,
}

impl Resource {
    /// The C library's number of the resource.
    const fn raw(self) -> libc::__rlimit_resource_t {
        match self {
            Self::Nofile => libc::RLIMIT_NOFILE,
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

/// `kill(2)`: `signal` sent to a process.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for no such process,
/// [`Errno::PERM`] for one this process may not signal.
pub fn kill_process(pid: Pid, signal: Signal) -> Result<(), Errno> {
    raw::process::kill(pid.0.get(), signal.0)
}

/// `kill(2)` with a negated ID: `signal` sent to every process of a group.
///
/// # Errors
///
/// What the kernel answered.
pub fn kill_process_group(group: Pid, signal: Signal) -> Result<(), Errno> {
    raw::process::kill(-group.0.get(), signal.0)
}

/// `pidfd_open(2)`: a descriptor of a process, which names it for as long
/// as it is open, whatever reuses its ID.
///
/// # Errors
///
/// What the kernel answered: [`Errno::SRCH`] for no such process.
pub fn pidfd_open(pid: Pid, flags: PidfdFlags) -> Result<OwnedFd, Errno> {
    raw::process::pidfd_open(pid.0.get(), flags.bits())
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

/// The first descriptor systemd passes a process it starts,
/// `SD_LISTEN_FDS_START`.
const LISTEN_FDS_START: RawFd = 3;

/// Whether this process has taken the descriptors it was passed (SC-11).
static LISTENED: AtomicBool = AtomicBool::new(false);

/// The descriptors systemd passed this process as it started it --
/// `sd_listen_fds(3)`, the sockets of a socket unit -- each owned and closed
/// when the process executes a program: none where it was passed none.
///
/// systemd says them in the environment: `LISTEN_PID`, the process they are
/// for, which a child that inherited the environment is not, and
/// `LISTEN_FDS`, how many, numbered from 3 on. The variables are left as
/// they are -- a program with threads cannot change its environment
/// soundly -- and the descriptors are taken once: a second call that finds
/// them fails, rather than make a second owner of each. It is to be called
/// before the process opens or closes any descriptor of its own: one closed
/// and opened again at a number the variables name would be owned twice,
/// which nothing in the variables can tell (SC-11).
///
/// # Errors
///
/// [`Errno::INVAL`] for a `LISTEN_PID` or `LISTEN_FDS` that is no number,
/// or more descriptors than numbers; [`Errno::ALREADY`] for a second call
/// once they were taken; [`Errno::BADF`] for a number the variables name
/// that is not open.
pub fn listened() -> Result<Vec<OwnedFd>, Errno> {
    let pid = std::env::var_os("LISTEN_PID");
    let count = std::env::var_os("LISTEN_FDS");
    taken(
        passed(getpid()?, pid.as_deref(), count.as_deref())?,
        &LISTENED,
    )
}

/// The numbers of the descriptors passed to the process `pid`, as the
/// variables `LISTEN_PID` and `LISTEN_FDS` say them: none where either is
/// not set or the descriptors are another process's.
///
/// # Errors
///
/// [`Errno::INVAL`] for a variable that is no number, or more descriptors
/// than numbers.
fn passed(pid: Pid, for_pid: Option<&OsStr>, count: Option<&OsStr>) -> Result<Range<RawFd>, Errno> {
    let number = |value: &OsStr| value.to_str()?.parse::<u32>().ok();
    let (Some(for_pid), Some(count)) = (for_pid, count) else {
        return Ok(LISTEN_FDS_START..LISTEN_FDS_START);
    };
    let for_pid = number(for_pid).ok_or(Errno::INVAL)?;
    let count = number(count).ok_or(Errno::INVAL)?;
    if for_pid != pid.as_raw_nonzero().get().cast_unsigned() {
        return Ok(LISTEN_FDS_START..LISTEN_FDS_START);
    }
    let end = RawFd::try_from(count)
        .ok()
        .and_then(|count| LISTEN_FDS_START.checked_add(count))
        .ok_or(Errno::INVAL)?;
    Ok(LISTEN_FDS_START..end)
}

/// The descriptors numbered `passed`, owned and closed on exec, where
/// `taken` says they have not been taken yet, which it says from here on;
/// none for no numbers, with `taken` left as it was.
///
/// # Errors
///
/// [`Errno::ALREADY`] where they were taken; [`Errno::BADF`] for a number
/// that is not open; what the kernel answered.
fn taken(passed: Range<RawFd>, taken: &AtomicBool) -> Result<Vec<OwnedFd>, Errno> {
    if passed.is_empty() {
        return Ok(Vec::new());
    }
    if taken.swap(true, Ordering::SeqCst) {
        return Err(Errno::ALREADY);
    }
    passed
        .map(|descriptor| {
            let file = raw::process::inherited(descriptor)?;
            crate::io::fcntl_setfd(&file, crate::io::FdFlags::CLOEXEC)?;
            Ok(file)
        })
        .collect()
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
    raw::process::pidfd_send_signal(process.as_fd(), signal.0)
}

/// `waitid(2)`: returns once the child is in the state `options` names.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INTR`] where a signal came first.
pub fn waitid(child: WaitId, options: WaitIdOptions) -> Result<(), Errno> {
    let WaitId::Pid(pid) = child;
    raw::process::waitid(pid.0.get().cast_unsigned(), options.bits().cast_signed())
}

/// `umask(2)`: the mask of the permissions new files are made without set;
/// the one before.
#[must_use = "the mask before is what a caller puts back"]
pub fn umask(mask: Mode) -> Mode {
    Mode::from_raw_mode(raw::process::umask(mask.bits()))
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
    let pid = pid.map_or(0, |pid| pid.0.get());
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

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::fd::{AsFd as _, IntoRawFd as _};
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::Command;
    use std::sync::atomic::AtomicBool;

    use super::{Pid, PidfdFlags, Resource, Rlimit, Signal, WaitId, WaitIdOptions};
    use crate::Errno;
    use crate::fs::Mode;
    use crate::io::FdFlags;
    use crate::raw::process::forked;

    #[test]
    fn the_descriptors_passed_are_those_the_environment_names_for_this_process() {
        let pid = Pid::from_raw(4242).expect("a process");
        let said = |for_pid: Option<&str>, count: Option<&str>| {
            super::passed(pid, for_pid.map(OsStr::new), count.map(OsStr::new))
        };
        assert_eq!(said(Some("4242"), Some("2")), Ok(3..5));
        assert_eq!(said(Some("4242"), Some("0")), Ok(3..3));
        // Unset, or for another process -- a child that inherited the
        // environment -- none.
        assert_eq!(said(None, Some("2")), Ok(3..3));
        assert_eq!(said(Some("4242"), None), Ok(3..3));
        assert_eq!(said(Some("4243"), Some("2")), Ok(3..3));
        // What is no number, or more descriptors than numbers, is refused.
        for (for_pid, count) in [
            ("pid", "2"),
            ("4242", "two"),
            ("-4242", "2"),
            ("4242", "-1"),
            ("4242", "2147483645"),
            ("4242", "4294967295"),
        ] {
            assert_eq!(
                said(Some(for_pid), Some(count)),
                Err(Errno::INVAL),
                "{for_pid} {count}"
            );
        }
        assert_eq!(said(Some("4242"), Some("2147483644")), Ok(3..i32::MAX));
        // A variable that is no text is no number either.
        let bytes: &OsStr = std::os::unix::ffi::OsStrExt::from_bytes(b"\xff");
        assert_eq!(
            super::passed(pid, Some(bytes), Some(OsStr::new("1"))),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn the_descriptors_passed_are_taken_once_and_closed_on_exec() {
        // A descriptor of the test's own, without `FD_CLOEXEC`, let go of
        // as an `OwnedFd` -- its number open and owned by nothing, as one
        // systemd passed is.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("passed");
        std::fs::write(&path, b"passed").expect("written");
        let file = std::fs::File::open(&path).expect("opened");
        crate::io::fcntl_setfd(&file, FdFlags::empty()).expect("set");
        assert_eq!(crate::io::fcntl_getfd(&file), Ok(FdFlags::empty()));
        let inode = crate::fs::fstat(&file).expect("its status").st_ino;
        let number = file.into_raw_fd();
        let guard = AtomicBool::new(false);
        // None to take leaves the guard as it was.
        assert_eq!(
            super::taken(number..number, &guard).map(|taken| taken.len()),
            Ok(0)
        );
        let taken = super::taken(number..number + 1, &guard).expect("taken");
        assert_eq!(taken.len(), 1);
        assert_eq!(
            crate::fs::fstat(&taken[0]).expect("its status").st_ino,
            inode
        );
        assert_eq!(crate::io::fcntl_getfd(&taken[0]), Ok(FdFlags::CLOEXEC));
        // A second take finds them taken, and touches no number.
        assert_eq!(
            super::taken(number..number + 1, &guard).map(drop),
            Err(Errno::ALREADY)
        );
        // A number that is not open -- none the process may open, past its
        // limit -- is refused, never owned.
        assert_eq!(
            super::taken(i32::MAX - 1..i32::MAX, &AtomicBool::new(false)).map(drop),
            Err(Errno::BADF)
        );
        // This process was passed nothing: `cargo test` is no socket unit.
        assert_eq!(super::listened().map(|taken| taken.len()), Ok(0));
    }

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
    fn an_id_is_positive_and_a_child_s_is_its_own() {
        assert_eq!(Pid::from_raw(0), None);
        assert_eq!(Pid::from_raw(-4), None);
        assert_eq!(
            Pid::from_raw(42).map(|pid| pid.as_raw_nonzero().get()),
            Some(42)
        );
        let mut child = Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        assert_eq!(pid.as_raw_nonzero().get().cast_unsigned(), child.id());
        super::kill_process(pid, Signal::KILL).expect("killed");
        let status = child.wait().expect("waited");
        assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));
    }

    /// The state `/proc/<pid>/stat` says `child` is in, once it is
    /// `wanted` or its deadline of a minute is gone.
    fn state_once(child: u32, wanted: char) -> char {
        let mut state = '?';
        for _ in 0..6000 {
            let stat = std::fs::read_to_string(format!("/proc/{child}/stat")).expect("its status");
            // The state follows the command's name, which is in parentheses.
            state = stat
                .rsplit_once(") ")
                .and_then(|(_, rest)| rest.chars().next())
                .expect("a state");
            if state == wanted {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        state
    }

    #[test]
    fn a_stopped_process_waits_until_it_is_continued() {
        use linux_raw_sys::general as kernel;
        for (ours, theirs) in [
            (Signal::KILL, kernel::SIGKILL),
            (Signal::TERM, kernel::SIGTERM),
            (Signal::STOP, kernel::SIGSTOP),
            (Signal::CONT, kernel::SIGCONT),
        ] {
            assert_eq!(ours.as_raw().cast_unsigned(), theirs);
        }
        let mut child = Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        super::kill_process(pid, Signal::STOP).expect("stopped");
        assert_eq!(state_once(child.id(), 'T'), 'T');
        super::kill_process(pid, Signal::CONT).expect("continued");
        assert_eq!(state_once(child.id(), 'S'), 'S');
        super::kill_process(pid, Signal::KILL).expect("killed");
        assert_eq!(child.wait().expect("waited").signal(), Some(libc::SIGKILL));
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
    fn a_process_group_is_signalled_whole() {
        use std::os::unix::process::CommandExt as _;
        let mut child = Command::new("/bin/sleep")
            .arg("60")
            .process_group(0)
            .spawn()
            .expect("started");
        let group = Pid::from_child(child.id()).expect("a child's ID");
        super::kill_process_group(group, Signal::TERM).expect("signalled");
        assert_eq!(child.wait().expect("waited").signal(), Some(libc::SIGTERM));
        assert_eq!(
            super::kill_process_group(group, Signal::TERM),
            Err(Errno::SRCH)
        );
        assert_eq!(super::kill_process(group, Signal::TERM), Err(Errno::SRCH));
    }

    #[test]
    fn a_process_s_descriptor_signals_it_and_waits_for_its_end() {
        let mut child = Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let pid = Pid::from_child(child.id()).expect("a child's ID");
        let process = super::pidfd_open(pid, PidfdFlags::empty()).expect("opened");
        super::pidfd_send_signal(&process, Signal::KILL).expect("killed");
        // Waited for without reaping: the child stays for the standard
        // library's own wait.
        super::waitid(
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
            super::waitid(WaitId::Pid(pid), WaitIdOptions::EXITED),
            Err(Errno::from_raw_os_error(libc::ECHILD))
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
        let child = Command::new("/bin/sleep")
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
}
