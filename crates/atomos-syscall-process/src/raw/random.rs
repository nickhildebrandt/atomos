// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/rand/syscalls.rs`; changed by atomos as
//! the crate's `ATTRIBUTION.md` says file by file.
//!
//! The kernel's randomness, moved here from atomos-syscall's `raw::random`
//! with its `SAFETY` comment (decision 0200, its amendment of 2026-12-24).

use super::counted;
use crate::Errno;

/// `getrandom(2)` into `buffer`, without flags: the bytes written.
pub(crate) fn getrandom(buffer: &mut [u8]) -> Result<usize, Errno> {
    let (pointer, length) = (buffer.as_mut_ptr().cast(), buffer.len());
    // SAFETY: SC-3 -- the buffer and its length; no flag.
    let written = counted(unsafe { libc::getrandom(pointer, length, 0) })?;
    Ok(written.min(length))
}
