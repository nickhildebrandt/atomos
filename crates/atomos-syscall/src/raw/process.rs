// SPDX-License-Identifier: Apache-2.0
//
// The calls follow rustix 1.1.6's libc backend (`backend/libc/process`) by
// Dan Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md).

//! A process's own calls: its IDs, signals, children, limits, root and
//! program.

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
    // SAFETY: integers only; SC-5 for what it returns.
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

/// What `waitid(2)` said of a child: its ID -- nought where it has not
/// ended and `WNOHANG` was asked -- how it ended (`CLD_*`) and its status:
/// the code it exited with, or the signal that ended it.
pub(crate) struct Waited {
    /// `si_pid`.
    pub(crate) pid: i32,
    /// `si_code`.
    pub(crate) code: i32,
    /// `si_status`.
    pub(crate) status: i32,
}

/// `waitid(2)` for the child a pidfd names (`P_PIDFD`).
pub(crate) fn waitid_pidfd(process: BorrowedFd<'_>, options: i32) -> Result<Waited, Errno> {
    let mut information: libc::siginfo_t = zeroed();
    let id = libc::id_t::try_from(process.as_raw_fd()).map_err(|_| Errno::BADF)?;
    // SAFETY: SC-2 for the pidfd; SC-4 -- a `siginfo_t` the call writes,
    // all zero before, so that its ID is nought where no child was waited.
    checked(unsafe { libc::waitid(libc::P_PIDFD, id, &raw mut information, options) })?;
    // SAFETY: SC-4 -- the call succeeded, so the union holds the child's
    // fields `SIGCHLD` carries, or noughts where none ended; integers,
    // valid for any bits.
    let (pid, status) = unsafe { (information.si_pid(), information.si_status()) };
    Ok(Waited {
        pid,
        code: information.si_code,
        status,
    })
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

/// `prlimit(2)`: a limit read, and set where `new` is given.
pub(crate) fn prlimit(
    pid: i32,
    resource: libc::__rlimit_resource_t,
    new: Option<&libc::rlimit64>,
) -> Result<libc::rlimit64, Errno> {
    let mut old: libc::rlimit64 = zeroed();
    let new = new.map_or(std::ptr::null(), std::ptr::from_ref);
    // SAFETY: SC-4 -- the new limit is a borrowed `rlimit64` or null, which
    // the call takes as "read only"; the old one is written and read only
    // after the call succeeded.
    checked(unsafe { libc::prlimit64(pid, resource, new, &raw mut old) })?;
    Ok(old)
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
    let vector: Vec<*const libc::c_char> = arguments
        .iter()
        .map(|argument| argument.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    // SAFETY: SC-1 for the path; SC-9 -- the vector ends with a null
    // pointer and every pointer before it is a borrowed C string, all of
    // which outlive the call. The call replaces the process or returns.
    unsafe { libc::execv(path.as_ptr(), vector.as_ptr()) };
    Errno::last()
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

/// A test's child: `child` run in a process forked from this one, which
/// ends by `exit(3)` -- so that what it ran is counted where coverage is
/// measured -- with 0 where `child` answered true; the status `waitpid(2)`
/// read.
///
/// A fork of a process with threads holds only the thread that forked:
/// the child does what one thread may, and ends. A lock another thread of
/// the test binary held at the fork -- the allocator's, standard error's --
/// stays held in the child, which would then wait for ever: the child is
/// waited for [`FORKED_WITHIN`] at most, then killed, and the test fails
/// saying so.
///
/// A panic in the child fails the test with the child's own words: where it
/// panicked and its message. The test harness captures a panic's message
/// in the test's thread, and the child, a copy of that thread, would write
/// it into a copy of the capture that ends with it; so the child's panic
/// is told over a socket of its own to this process, which says it --
/// beside the deadline's words too, where the child told it and then did
/// not end. The panic hook that tells it is set once, before the first
/// fork, so that no child holds the hook's lock as a thread left it; it
/// finds the child's socket in [`CHILD_S_REPORT`], which only a child
/// sets. What it takes in the child is the hook's lock to read, which no
/// thread writes after, and the allocator's, which the C library hands a
/// child unheld.
#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the tests' child, which runs a closure and ends, and becomes no program (ci/owners.tsv)"
)]
pub(crate) fn forked(child: impl FnOnce() -> bool) -> libc::c_int {
    use std::io::Read as _;
    use std::os::fd::AsFd as _;
    // Set before any fork of ours -- a thread that forks waits here until it
    // is set -- so that no child is a copy of a process whose hook was being
    // set, which would leave the hook's lock held in the child for ever.
    static HOOK_SET: std::sync::Once = std::sync::Once::new();
    HOOK_SET.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic| match CHILD_S_REPORT.get() {
            Some(report) => drop(std::io::Write::write_all(
                &mut &*report,
                format!("{panic}").as_bytes(),
            )),
            None => previous(panic),
        }));
    });
    // The child's end never waits: a report longer than the socket holds is
    // cut, never a child kept from ending. Ours is read once the child has
    // ended, and never waits either: a process the child left behind may
    // hold its end open.
    let (told, telling) =
        std::os::unix::net::UnixStream::pair().expect("a socket pair for the child's report");
    telling
        .set_nonblocking(true)
        .expect("the child's end not waiting");
    // The child's end far above the numbers a test puts descriptors at,
    // which `close_above_standard_streams` leaves it -- moved there before
    // the fork, so that a process allowed fewer descriptors fails here,
    // saying so, and never in a child that could not yet tell it. The C
    // library's errno says what the kernel answered.
    let telling = std::os::unix::net::UnixStream::from(
        super::io::dup(telling.as_fd(), REPORT_FROM).unwrap_or_else(|_| {
            panic!(
                "the report's socket at {REPORT_FROM} or above: {}",
                Errno::last()
            )
        }),
    );
    // SAFETY: SC-16 -- fork(2) takes nothing; in the child only this
    // thread runs, and it runs `child` and exits without returning into the
    // test.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        drop(told);
        // A child's child keeps the first child's socket: its panic is told
        // to the test, as the first child's own is.
        drop(CHILD_S_REPORT.set(telling));
        let passed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(child));
        std::process::exit(i32::from(!matches!(passed, Ok(true))));
    }
    drop(telling);
    assert!(pid > 0, "fork: {}", Errno::last());
    // Its end told by its pidfd, ready to read once it has ended, and
    // waited for until the deadline; a signal makes it wait again for what
    // is left.
    // The C library's errno says what the kernel answered, as the fork's
    // assertion above reads it.
    let process = pidfd_open(pid, 0)
        .unwrap_or_else(|_| panic!("pidfd_open of the forked child: {}", Errno::last()));
    let deadline = std::time::Instant::now() + FORKED_WITHIN;
    let ended = loop {
        let left = crate::time::Timespec::from(
            deadline.saturating_duration_since(std::time::Instant::now()),
        );
        let mut watched = [crate::event::PollFd::new(
            &process,
            crate::event::PollFlags::IN,
        )];
        match crate::event::poll(&mut watched, Some(&left)) {
            Err(Errno::INTR) => {}
            polled => break polled.map(|ready| ready > 0),
        }
    }
    .unwrap_or_else(|_| panic!("poll of the forked child's pidfd: {}", Errno::last()));
    // What the child told, once it has ended or is killed: whatever the
    // read ends on -- the end of the stream, or nothing more ready -- what
    // came before it is the report.
    let report = || {
        told.set_nonblocking(true).expect("our end not waiting");
        let mut report = Vec::new();
        drop((&told).read_to_end(&mut report));
        String::from_utf8_lossy(&report).into_owned()
    };
    let mut status = 0;
    if !ended {
        // SAFETY: SC-16, SC-4 -- a child of this process, not yet reaped, so
        // its ID is still its own; then reaped, its status written into ours.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, &raw mut status, 0);
        }
        panic!(
            "the forked child did not end within {FORKED_WITHIN:?}: a lock held at the fork? {}",
            report()
        );
    }
    // SAFETY: SC-4 -- the child just forked, ended and not yet reaped, and a
    // status the call writes; it does not wait, as the child has ended.
    let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
    assert_eq!(waited, pid, "waitpid: {}", Errno::last());
    let report = report();
    assert!(
        report.is_empty(),
        "the forked child (status {status:#x}) {report}"
    );
    status
}

/// The socket over which a child [`forked`] made tells its panic; set in
/// the child alone, and read by the panic hook without a lock.
#[cfg(test)]
static CHILD_S_REPORT: std::sync::OnceLock<std::os::unix::net::UnixStream> =
    std::sync::OnceLock::new();

/// The lowest number a child's report socket takes: far above the numbers
/// a test's child puts descriptors at, and below the 1024 a process may
/// open by default.
#[cfg(test)]
pub(crate) const REPORT_FROM: libc::c_int = 512;

/// The number of the report socket of the child [`forked`] made that calls
/// it.
#[cfg(test)]
pub(crate) fn child_s_report() -> libc::c_uint {
    let report = CHILD_S_REPORT
        .get()
        .expect("asked in a child that forked made");
    libc::c_uint::try_from(report.as_raw_fd()).expect("a descriptor's number")
}

/// How long [`forked`] waits for its child, which runs through as a program
/// the test starts here does (`Timeout::Start`, §5d rule 35): what the
/// slowest child does -- a namespace made and a file system mounted --
/// takes milliseconds. Shorter than the 120 s it had, a departure from rule
/// 35 the coordinator granted on 2026-12-25 (roadmap M0.436): those 120 s
/// had no measured cause.
#[cfg(test)]
pub(crate) const FORKED_WITHIN: std::time::Duration =
    atomos_testkit::timeout::Timeout::Start.duration();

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

    /// Verifies: REQ-SYSCALL-103. Technique: partition. Oracle: specification.
    /// A child's answer is its exit status: nought for true, one for false,
    /// and neither fails the test by itself.
    #[test]
    fn a_forked_child_s_answer_is_its_exit_status() {
        assert_eq!(super::forked(|| true), 0);
        let status = super::forked(|| false);
        assert!(libc::WIFEXITED(status), "{status:#x}");
        assert_eq!(libc::WEXITSTATUS(status), 1);
    }

    /// Verifies: REQ-SYSCALL-103. Technique: fault-injection. Oracle: specification.
    /// A child that panics fails the test with its own words and place: a
    /// failure under load is then known by its cause, never by a status
    /// alone.
    #[test]
    fn a_forked_child_s_panic_fails_the_test_with_its_place_and_words() {
        let line = line!() + 2;
        let failed = std::panic::catch_unwind(|| {
            super::forked(|| panic!("the child's own words, {}", 7 * 6))
        })
        .expect_err("the test failed");
        let said = failed
            .downcast_ref::<String>()
            .expect("the test's failure in words");
        assert!(
            said.starts_with("the forked child (status 0x100) "),
            "{said}"
        );
        assert!(said.contains(&format!("{}:{line}:", file!())), "{said}");
        assert!(said.ends_with("the child's own words, 42"), "{said}");
    }

    /// Verifies: REQ-SYSCALL-103. Technique: fault-injection. Oracle: specification.
    /// A child made as bare as a service -- every descriptor above its
    /// standard streams closed -- still tells its panic, and the numbers
    /// above them are free for the test's own.
    #[test]
    fn a_bare_child_s_panic_is_told_and_its_numbers_are_the_test_s() {
        let failed = std::panic::catch_unwind(|| {
            super::forked(|| {
                crate::raw::io::close_above_standard_streams();
                let first = tempfile::tempfile().expect("a file");
                assert_eq!(std::os::fd::AsRawFd::as_raw_fd(&first), 3);
                panic!("told though bare")
            })
        })
        .expect_err("the test failed");
        let said = failed
            .downcast_ref::<String>()
            .expect("the test's failure in words");
        assert!(said.ends_with("told though bare"), "{said}");
    }

    /// Verifies: REQ-SYSCALL-103. Technique: fault-injection. Oracle: specification.
    /// A process allowed fewer descriptors than the report's number fails
    /// before it forks, saying so: here a child allowed 256, whose own
    /// `forked` is refused and tells the test -- it ends with one, its
    /// answer never reached.
    #[test]
    fn a_report_that_cannot_be_made_fails_before_the_fork() {
        let failed = std::panic::catch_unwind(|| {
            super::forked(|| {
                let allowed =
                    crate::process::getrlimit(crate::process::Resource::Nofile).expect("the limit");
                crate::process::setrlimit(
                    crate::process::Resource::Nofile,
                    crate::process::Rlimit {
                        current: Some(256),
                        maximum: allowed.maximum,
                    },
                )
                .expect("lowered");
                super::forked(|| true);
                true
            })
        })
        .expect_err("the test failed");
        let said = failed
            .downcast_ref::<String>()
            .expect("the test's failure in words");
        assert!(
            said.starts_with("the forked child (status 0x100) "),
            "{said}"
        );
        assert!(
            said.contains(&format!(
                "the report's socket at {} or above: ",
                super::REPORT_FROM
            )),
            "{said}"
        );
    }
}
