// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/process/syscalls.rs`,
//! `src/backend/libc/thread/syscalls.rs`; the IDs, the scheduler's policy,
//! `execv`, `execve`, glibc's `pidfd_getpid` declared by hand and the signal
//! set's calls are atomos's own.
//!
//! A process's own calls: its IDs, signals, children, root and program.

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{checked, checked_long, owned_long, returned, zeroed};

/// `getuid(2)`.
pub(crate) fn getuid() -> u32 {
    // SAFETY: SC-16 -- no argument; it cannot fail.
    unsafe { libc::getuid() }
}

/// `geteuid(2)`.
pub(crate) fn geteuid() -> u32 {
    // SAFETY: SC-16 -- no argument; it cannot fail.
    unsafe { libc::geteuid() }
}

/// `getgid(2)`.
pub(crate) fn getgid() -> u32 {
    // SAFETY: SC-16 -- no argument; it cannot fail.
    unsafe { libc::getgid() }
}

/// `getegid(2)`.
pub(crate) fn getegid() -> u32 {
    // SAFETY: SC-16 -- no argument; it cannot fail.
    unsafe { libc::getegid() }
}

/// `mallopt(3)`: a parameter of the C library's allocator set; whether it
/// was taken.
pub(crate) fn mallopt(parameter: libc::c_int, value: libc::c_int) -> bool {
    // SAFETY: SC-16 -- two integers, which the C library checks; it reads
    // and writes its allocator's own settings alone, no memory of ours.
    unsafe { libc::mallopt(parameter, value) == 1 }
}

/// `pidfd_open(2)`, through `syscall(2)`.
pub(crate) fn pidfd_open(pid: i32, flags: u32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-16; SC-5 for what it returns.
    owned_long(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, flags) })
}

/// `getpid(2)`.
pub(crate) fn getpid() -> i32 {
    // SAFETY: SC-16 -- no argument; it cannot fail.
    unsafe { libc::getpid() }
}

/// `pidfd_getfd(2)`, through `syscall(2)`, with no flags, the only value
/// the kernel takes.
pub(crate) fn pidfd_getfd(process: BorrowedFd<'_>, target: i32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-2 for the pidfd; `target` is a number in the other
    // process's table, which the kernel looks up and duplicates -- nothing
    // of this process is closed or replaced; SC-5 for what it returns.
    owned_long(unsafe { libc::syscall(libc::SYS_pidfd_getfd, process.as_raw_fd(), target, 0) })
}

/// `pidfd_send_signal(2)`, through `syscall(2)`, with no `siginfo`.
pub(crate) fn pidfd_send_signal(process: BorrowedFd<'_>, signal: i32) -> Result<(), Errno> {
    // SAFETY: SC-2; the `siginfo` pointer is null, which the call takes
    // as "as kill(2) would send it", and the flags are none.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            process.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    })
    .map(drop)
}

/// `pivot_root(2)`, through `syscall(2)`: glibc has no wrapper.
pub(crate) fn pivot_root(new: &CStr, old: &CStr) -> Result<(), Errno> {
    // SAFETY: SC-1 for both paths.
    checked_long(unsafe { libc::syscall(libc::SYS_pivot_root, new.as_ptr(), old.as_ptr()) })
        .map(drop)
}

/// `setsid(2)`.
pub(crate) fn setsid() -> Result<i32, Errno> {
    // SAFETY: SC-16 -- no argument.
    checked(unsafe { libc::setsid() })
}

/// `sched_setscheduler(2)`: a thread's policy, its flags or-ed in, and its
/// static priority.
pub(crate) fn sched_setscheduler(
    thread: i32,
    policy: libc::c_int,
    priority: libc::c_int,
) -> Result<(), Errno> {
    let parameter = libc::sched_param {
        sched_priority: priority,
    };
    // SAFETY: SC-4 -- a `sched_param` of this function's own, borrowed for
    // the call, which reads it.
    checked(unsafe { libc::sched_setscheduler(thread, policy, &raw const parameter) }).map(drop)
}

/// `sched_getscheduler(2)`: a thread's policy, its flags or-ed in.
pub(crate) fn sched_getscheduler(thread: i32) -> Result<libc::c_int, Errno> {
    // SAFETY: SC-16 -- a number alone; the kernel looks the thread up.
    checked(unsafe { libc::sched_getscheduler(thread) })
}

/// `sched_getparam(2)`: a thread's static priority.
pub(crate) fn sched_getparam(thread: i32) -> Result<libc::c_int, Errno> {
    let mut parameter = libc::sched_param { sched_priority: 0 };
    // SAFETY: SC-4 -- a `sched_param` the call writes, its one field
    // starting at nought, read only after it succeeded.
    checked(unsafe { libc::sched_getparam(thread, &raw mut parameter) })?;
    Ok(parameter.sched_priority)
}

/// `setpriority(2)` of `PRIO_PROCESS`: a thread's nice value.
pub(crate) fn setpriority(thread: u32, nice: libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-16 -- numbers alone; the kernel looks the thread up.
    checked(unsafe { libc::setpriority(libc::PRIO_PROCESS, thread, nice) }).map(drop)
}

/// `sched_setaffinity(2)`, through `syscall(2)`: the processors a thread
/// may run on, a bit each in `mask`.
pub(crate) fn sched_setaffinity(thread: i32, mask: &[libc::c_ulong]) -> Result<(), Errno> {
    // SAFETY: SC-4 -- the mask is a borrowed slice, its length in bytes
    // passed with it, which the call reads.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_sched_setaffinity,
            thread,
            std::mem::size_of_val(mask),
            mask.as_ptr(),
        )
    })
    .map(drop)
}

/// `sched_getaffinity(2)`, through `syscall(2)`: the processors a thread
/// may run on, written into `mask`; the bytes written.
pub(crate) fn sched_getaffinity(thread: i32, mask: &mut [libc::c_ulong]) -> Result<usize, Errno> {
    // SAFETY: SC-4 -- the mask is a borrowed slice of this caller's own,
    // its length in bytes passed with it, which the call writes within.
    let written = checked_long(unsafe {
        libc::syscall(
            libc::SYS_sched_getaffinity,
            thread,
            std::mem::size_of_val(mask),
            mask.as_mut_ptr(),
        )
    })?;
    usize::try_from(written).map_err(|_| Errno::INVAL)
}

/// `execv(3)`: this process becomes the program at `path`, its arguments
/// `arguments`; returns only on failure.
#[expect(
    clippy::disallowed_methods,
    reason = "the handover's one exec, by its absolute path (CONTRIBUTING.md \u{a7}3, decision 0009; ci/owners.tsv)"
)]
pub(crate) fn execv(path: &CStr, arguments: &[&CStr]) -> Errno {
    let vector = vector(arguments);
    // SAFETY: SC-1 for the path; SC-9 -- the vector ends with a null
    // pointer and every pointer before it is a borrowed C string, all of
    // which outlive the call. The call replaces the process or returns.
    unsafe { libc::execv(path.as_ptr(), vector.as_ptr()) };
    Errno::last()
}

/// A vector of C strings the C library reads, ended by a null pointer
/// (SC-9), borrowed from `strings` for as long as it lives.
fn vector(strings: &[&CStr]) -> Vec<*const libc::c_char> {
    strings
        .iter()
        .map(|string| string.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect()
}

/// `execve(2)`: this process becomes the program at `path`, its arguments
/// `arguments` and its environment `environment`; returns only on failure.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-syscall's one exec with an explicit environment, by its absolute path (CONTRIBUTING.md \u{a7}3; ci/owners.tsv)"
)]
pub(crate) fn execve(path: &CStr, arguments: &[&CStr], environment: &[&CStr]) -> Errno {
    let arguments = vector(arguments);
    let environment = vector(environment);
    // SAFETY: SC-1 for the path; SC-9 for both vectors, each ended by a null
    // pointer, every pointer before it a borrowed C string, all of which
    // outlive the call. The call replaces the process or returns.
    unsafe { libc::execve(path.as_ptr(), arguments.as_ptr(), environment.as_ptr()) };
    Errno::last()
}

// SAFETY: SC-17 -- a declaration, no call: glibc's own prototype of the
// function, whose call below names the preconditions it rests on.
unsafe extern "C" {
    /// glibc 2.39's `pidfd_getpid(3)`: the ID of the process a pidfd names,
    /// as its `/proc/self/fdinfo` entry says it. The `libc` crate does not
    /// declare it; the declaration is glibc's `<sys/pidfd.h>`, word for
    /// word.
    fn pidfd_getpid(pidfd: libc::c_int) -> libc::pid_t;
}

/// `pidfd_getpid(3)`: the ID of the process `process` names.
pub(crate) fn pidfd_pid(process: BorrowedFd<'_>) -> Result<i32, Errno> {
    // SAFETY: SC-17 for the declaration; SC-2 -- a borrowed descriptor,
    // which the C library reads the entry of; SC-16 -- no memory of ours is
    // handed over.
    checked(unsafe { pidfd_getpid(process.as_raw_fd()) })
}

/// `sigemptyset(3)`, then `sigaddset(3)` of each of `signals`: a set of
/// signals, made by calls whose precondition -- a set the first
/// initialised -- is theirs together.
pub(crate) fn signal_set(signals: &[i32]) -> Result<libc::sigset_t, Errno> {
    let mut set: libc::sigset_t = zeroed();
    // SAFETY: SC-4 -- a set of this function's own, borrowed for the call,
    // which initialises it.
    checked(unsafe { libc::sigemptyset(&raw mut set) })?;
    for &signal in signals {
        // SAFETY: SC-4 -- the set `sigemptyset` initialised; the C library
        // refuses a number that is no signal.
        checked(unsafe { libc::sigaddset(&raw mut set, signal) })?;
    }
    Ok(set)
}

/// `pthread_sigmask(3)` with `SIG_BLOCK`: the calling thread's mask
/// widened by `set`, and inherited by every thread it starts after.
pub(crate) fn block(set: &libc::sigset_t) -> Result<(), Errno> {
    // SAFETY: SC-4 -- an initialised set the call reads; no old mask asked.
    returned(unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, set, std::ptr::null_mut()) })
}

/// `sigwait(3)`: the next of `set`'s signals pending, taken.
pub(crate) fn sigwait(set: &libc::sigset_t) -> Result<i32, Errno> {
    let mut signal: libc::c_int = 0;
    // SAFETY: SC-4 -- an initialised set the call reads, and an integer it
    // writes the signal to.
    returned(unsafe { libc::sigwait(set, &raw mut signal) })?;
    Ok(signal)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    /// Verifies: REQ-CI-57. Technique: exhaustive. Oracle: specification.
    /// Each of the C library's ways to start a program that ci/owners.tsv
    /// refuses is a function of the C library's the row names: each
    /// `expect` below is fulfilled only where Clippy's row resolves to the
    /// function it is written beside -- a row misspelt would pass over every
    /// crate, as `allow-invalid` lets it, and fails here instead -- and no two
    /// rows name one function.
    #[test]
    fn each_starter_of_the_c_library_is_a_function_its_row_refuses() {
        let mut starters: BTreeSet<*const ()> = BTreeSet::new();
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of system resolves"
        )]
        starters.insert(libc::system as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of popen resolves"
        )]
        starters.insert(libc::popen as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of execv resolves"
        )]
        starters.insert(libc::execv as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of execve resolves"
        )]
        starters.insert(libc::execve as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of execveat resolves"
        )]
        starters.insert(libc::execveat as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of execvp resolves"
        )]
        starters.insert(libc::execvp as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of execvpe resolves"
        )]
        starters.insert(libc::execvpe as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of execl resolves"
        )]
        starters.insert(libc::execl as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of execle resolves"
        )]
        starters.insert(libc::execle as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of execlp resolves"
        )]
        starters.insert(libc::execlp as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of fexecve resolves"
        )]
        starters.insert(libc::fexecve as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of posix_spawn resolves"
        )]
        starters.insert(libc::posix_spawn as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of posix_spawnp resolves"
        )]
        starters.insert(libc::posix_spawnp as *const ());
        #[expect(clippy::disallowed_methods, reason = "proves the row of fork resolves")]
        starters.insert(libc::fork as *const ());
        #[expect(
            clippy::disallowed_methods,
            deprecated,
            reason = "proves the row of vfork resolves, which the C library's crate exports deprecated"
        )]
        starters.insert(libc::vfork as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of forkpty resolves"
        )]
        starters.insert(libc::forkpty as *const ());
        #[expect(
            clippy::disallowed_methods,
            reason = "proves the row of clone resolves"
        )]
        starters.insert(libc::clone as *const ());
        // No two rows name one function, and each is one.
        assert_eq!(starters.len(), 17);
        assert!(starters.iter().all(|starter| !starter.is_null()));
    }
}
