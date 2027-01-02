// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix has no signalfd(2).
//!
//! A thread's signal mask and the signals read from a descriptor.

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{checked, counted, owned, returned, zeroed};

/// A `sigset_t` of the signals `numbers`, made by `sigemptyset(3)` and
/// `sigaddset(3)`: the C library's own layout, which is not the caller's
/// to write. Several calls, whose precondition is the one set's.
pub(crate) fn sigset(numbers: impl Iterator<Item = i32>) -> Result<libc::sigset_t, Errno> {
    let mut set: libc::sigset_t = zeroed();
    // SAFETY: SC-4 -- the `sigset_t` the call writes, owned here.
    checked(unsafe { libc::sigemptyset(&raw mut set) })?;
    for number in numbers {
        // SAFETY: SC-4 -- the same set, which the call reads and writes;
        // a number it does not know it refuses with EINVAL.
        checked(unsafe { libc::sigaddset(&raw mut set, number) })?;
    }
    Ok(set)
}

/// `pthread_sigmask(3)`: the mask it was before. It returns its error
/// number rather than setting `errno`.
pub(crate) fn pthread_sigmask(how: i32, set: &libc::sigset_t) -> Result<libc::sigset_t, Errno> {
    let mut before: libc::sigset_t = zeroed();
    // SAFETY: SC-4 -- the borrowed set the call reads, and the set it writes
    // the mask before into, owned here.
    returned(unsafe { libc::pthread_sigmask(how, set, &raw mut before) })?;
    Ok(before)
}

/// Whether the signal `number` is in `set`, by `sigismember(3)`: the C
/// library's own layout, which is not the caller's to read.
pub(crate) fn is_member(set: &libc::sigset_t, number: i32) -> Result<bool, Errno> {
    // SAFETY: SC-4 -- the borrowed set the call reads; a number it does not
    // know it refuses with EINVAL.
    Ok(checked(unsafe { libc::sigismember(set, number) })? == 1)
}

/// `signalfd(2)` of a new descriptor (`-1`).
pub(crate) fn signalfd(set: &libc::sigset_t, flags: i32) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-4 -- the borrowed set the call reads; SC-5 for what it
    // returns.
    owned(unsafe { libc::signalfd(-1, set, flags) })
}

/// `read(2)` of one `signalfd_siginfo` from a signalfd: a read shorter
/// than the whole record is `EINVAL`.
pub(crate) fn signalfd_read(signalfd: BorrowedFd<'_>) -> Result<libc::signalfd_siginfo, Errno> {
    let mut information: libc::signalfd_siginfo = zeroed();
    let length = size_of::<libc::signalfd_siginfo>();
    // SAFETY: SC-2; SC-3 and SC-4 -- the record the kernel writes, owned
    // here, and its length; read below only after the read succeeded and
    // filled it whole.
    let read = counted(unsafe {
        libc::read(
            signalfd.as_raw_fd(),
            (&raw mut information).cast::<libc::c_void>(),
            length,
        )
    })?;
    if read != length {
        return Err(Errno::INVAL);
    }
    Ok(information)
}

/// How many signals [`interrupt_with`]'s handler has taken.
#[cfg(test)]
pub(crate) static INTERRUPTIONS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// `sigaction(2)` for the crate's tests: `signal` caught by a handler that
/// counts it in [`INTERRUPTIONS`], a call it interrupts ended with `EINTR`
/// and never restarted (no `SA_RESTART`) -- as a foreign library's handler
/// may leave a call of atomos's, where atomos's own handler restarts it.
#[cfg(test)]
pub(crate) fn interrupt_with(signal: i32) -> Result<(), Errno> {
    /// The handler: an atomic count, which a handler may make.
    extern "C" fn counted(_: libc::c_int) {
        INTERRUPTIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    let action = libc::sigaction {
        sa_sigaction: counted as extern "C" fn(libc::c_int) as libc::sighandler_t,
        sa_mask: sigset(std::iter::empty())?,
        sa_flags: 0,
        sa_restorer: None,
    };
    // SAFETY: SC-4 -- the action ours and borrowed for the call, the old
    // one not asked for, a null pointer the call takes; the handler is a
    // plain `extern "C" fn` that only adds to an atomic, which is
    // async-signal-safe. A number that is no signal, or one that cannot be
    // caught, fails with EINVAL and changes nothing.
    checked(unsafe { libc::sigaction(signal, &raw const action, std::ptr::null_mut()) }).map(drop)
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    #[test]
    fn what_the_c_library_refuses_is_its_error() {
        // Signal nought is no signal.
        assert_eq!(super::sigset([0].into_iter()).err(), Some(Errno::INVAL));
        let set = super::sigset(std::iter::empty()).expect("an empty set");
        assert_eq!(super::is_member(&set, 0), Err(Errno::INVAL));
        assert_eq!(super::is_member(&set, 1), Ok(false));
        // A way of masking the call does not know, which `signal` never
        // hands it, answered by its return value.
        assert_eq!(super::pthread_sigmask(-1, &set).err(), Some(Errno::INVAL));
    }
}
