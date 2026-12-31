// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix has no requests of a namespace's descriptor (decision 0125).
//!
//! The two questions `ioctl_ns(2)` answers of a user namespace's descriptor
//! that atomos asks: whose it is, and which is its parent.

use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{checked, owned};

/// `ioctl(NS_GET_OWNER_UID)`: the user ID of the namespace's owner, as the
/// caller's namespace maps it.
pub(crate) fn owner_uid(namespace: BorrowedFd<'_>) -> Result<u32, Errno> {
    let mut owner: libc::uid_t = 0;
    // SAFETY: SC-2; SC-7 -- `NS_GET_OWNER_UID` is defined with a pointer to
    // a `uid_t`, which the kernel writes whole and no more; the pointer is
    // to this frame's own, for the call alone, read only after the call
    // succeeded (SC-4).
    checked(unsafe {
        libc::ioctl(
            namespace.as_raw_fd(),
            libc::NS_GET_OWNER_UID,
            &raw mut owner,
        )
    })?;
    Ok(owner)
}

/// `ioctl(NS_GET_PARENT)`: a descriptor of the namespace's parent.
pub(crate) fn parent(namespace: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-2; SC-7 -- `NS_GET_PARENT` is defined with no argument and
    // reads or writes no memory of the process; SC-5 for the descriptor it
    // returns.
    owned(unsafe { libc::ioctl(namespace.as_raw_fd(), libc::NS_GET_PARENT) })
}
