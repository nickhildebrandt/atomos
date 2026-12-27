// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: rustix has no signalfd(2) (ATTRIBUTION.md).

//! A thread's signal mask and the signals read from a descriptor.

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{checked, counted, owned, zeroed};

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

/// `pthread_sigmask(3)`: the mask changed, and the mask before answered. It
/// returns its error number rather than setting `errno`.
pub(crate) fn pthread_sigmask(how: i32, set: &libc::sigset_t) -> Result<libc::sigset_t, Errno> {
    let mut before: libc::sigset_t = zeroed();
    // SAFETY: SC-4 -- the borrowed set the call reads, and the mask before,
    // owned here, which it writes and which is read only after it succeeded.
    let answered = unsafe { libc::pthread_sigmask(how, set, &raw mut before) };
    if answered != 0 {
        return Err(Errno::from_raw_os_error(answered));
    }
    Ok(before)
}

/// `sigismember(3)`: whether `set` holds the signal `number`, a number the
/// C library takes.
pub(crate) fn sigismember(set: &libc::sigset_t, number: i32) -> Result<bool, Errno> {
    // SAFETY: SC-4 -- the borrowed set the call only reads; a number it does
    // not know it refuses with EINVAL.
    checked(unsafe { libc::sigismember(set, number) }).map(|member| member == 1)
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

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    #[test]
    fn what_the_c_library_refuses_is_its_error() {
        // Signal nought is no signal.
        assert_eq!(super::sigset([0].into_iter()).err(), Some(Errno::INVAL));
        let set = super::sigset(std::iter::empty()).expect("an empty set");
        // A way of masking the call does not know, which `signal` never
        // hands it, answered by its return value.
        assert_eq!(super::pthread_sigmask(-1, &set).err(), Some(Errno::INVAL));
        // A number that is no signal.
        assert_eq!(super::sigismember(&set, 0), Err(Errno::INVAL));
    }
}
