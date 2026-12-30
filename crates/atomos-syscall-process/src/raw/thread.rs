// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/thread/syscalls.rs`; changed by atomos
//! as the crate's `ATTRIBUTION.md` says file by file.
//!
//! A thread's own call: the namespaces it leaves.

use super::checked;
use crate::Errno;

/// `unshare(2)`. The flags never hold `CLONE_FILES` (SC-8):
/// `thread::UnshareFlags` has no constant for it, and `thread::unshare`
/// passes no other bits.
pub(crate) fn unshare(flags: libc::c_int) -> Result<(), Errno> {
    // SAFETY: SC-8 -- an integer, without `CLONE_FILES`; a namespace of its
    // own changes no memory and closes no descriptor of another thread's.
    checked(unsafe { libc::unshare(flags) }).map(drop)
}
