// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! rustix has no seccomp (decision 0139).
//!
//! seccomp(2) and its notifications' `ioctl`s.

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{checked, checked_long, owned_long, zeroed};

/// `seccomp(SECCOMP_SET_MODE_FILTER)` of a program whose every instruction
/// is one `seccomp::Instruction` makes (SC-12); with
/// `SECCOMP_FILTER_FLAG_NEW_LISTENER`, the listener's descriptor, which
/// `owned` then owns.
fn set_mode_filter(
    program: &[libc::sock_filter],
    flags: libc::c_ulong,
) -> Result<libc::c_long, Errno> {
    let len = libc::c_ushort::try_from(program.len()).map_err(|_| Errno::INVAL)?;
    let fprog = libc::sock_fprog {
        len,
        filter: program.as_ptr().cast_mut(),
    };
    // SAFETY: SC-4 -- the kernel's `sock_fprog`, borrowed for the call,
    // pointing at the borrowed program and holding its length, which the
    // kernel copies and checks before it is used (a jump out of it, or an
    // end without a return, is `EINVAL`); SC-12 -- every instruction is one
    // `seccomp::Instruction` makes, so no program returns a value it
    // computed or an error of nought, and every call the filter lets
    // through either runs or fails as a call does, or with `ENOSYS`.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            flags,
            &raw const fprog,
        )
    })
}

/// The filter installed for the calling thread.
pub(crate) fn install(program: &[libc::sock_filter]) -> Result<(), Errno> {
    set_mode_filter(program, 0).map(drop)
}

/// The filter installed for the calling thread, and a listener of its
/// notifications.
pub(crate) fn install_with_listener(program: &[libc::sock_filter]) -> Result<OwnedFd, Errno> {
    owned_long(set_mode_filter(
        program,
        libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
    )?)
}

/// `ioctl(SECCOMP_IOCTL_NOTIF_RECV)`: the next call a filtered task waits
/// in, once there is one.
pub(crate) fn notify_receive(listener: BorrowedFd<'_>) -> Result<libc::seccomp_notif, Errno> {
    let mut notification: libc::seccomp_notif = zeroed();
    // SAFETY: SC-2; SC-7 -- the request is defined with a `seccomp_notif`
    // the kernel writes, and it must be all zero before (SC-4), which it is.
    checked(unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_RECV,
            &raw mut notification,
        )
    })?;
    Ok(notification)
}

/// `ioctl(SECCOMP_IOCTL_NOTIF_SEND)` with
/// `SECCOMP_USER_NOTIF_FLAG_CONTINUE`: the call notification `id` stands
/// for made as though no filter had asked, which is the only answer this
/// crate gives (SC-12).
pub(crate) fn notify_continue(listener: BorrowedFd<'_>, id: u64) -> Result<(), Errno> {
    let flags = u32::try_from(libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE).map_err(|_| Errno::INVAL)?;
    let mut response = libc::seccomp_notif_resp {
        id,
        val: 0,
        error: 0,
        flags,
    };
    // SAFETY: SC-2; SC-7 -- the request is defined with a
    // `seccomp_notif_resp` the kernel reads, borrowed for the call; with
    // `CONTINUE` the kernel requires its value and error nought, and the
    // call runs for real rather than taking an answer of ours.
    checked(unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_SEND,
            &raw mut response,
        )
    })
    .map(drop)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_notifications_are_laid_out_as_the_kernel_writes_them() {
        use linux_raw_sys::ptrace as kernel;
        assert_eq!(
            std::mem::size_of::<libc::seccomp_notif>(),
            std::mem::size_of::<kernel::seccomp_notif>()
        );
        assert_eq!(
            std::mem::size_of::<libc::seccomp_notif_resp>(),
            std::mem::size_of::<kernel::seccomp_notif_resp>()
        );
        assert_eq!(
            std::mem::offset_of!(libc::seccomp_notif, data),
            std::mem::offset_of!(kernel::seccomp_notif, data)
        );
        assert_eq!(
            std::mem::size_of::<libc::seccomp_data>(),
            std::mem::size_of::<kernel::seccomp_data>()
        );
        assert_eq!(
            std::mem::size_of::<libc::sock_filter>(),
            std::mem::size_of::<kernel::sock_filter>()
        );
        assert_eq!(
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            u64::from(kernel::SECCOMP_FILTER_FLAG_NEW_LISTENER)
        );
        assert_eq!(
            libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE,
            u64::from(kernel::SECCOMP_USER_NOTIF_FLAG_CONTINUE)
        );
        assert_eq!(
            libc::SECCOMP_SET_MODE_FILTER,
            kernel::SECCOMP_SET_MODE_FILTER
        );
    }
}
