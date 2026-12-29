// SPDX-License-Identifier: Apache-2.0
//
// The call follows rustix 1.1.6's libc backend (`backend/libc/rand`) by Dan
// Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md).

//! The kernel's randomness, moved here from atomos-syscall's `raw::random`
//! with its `SAFETY` comment (decision 0200, its amendment of 2026-12-24).

use crate::Errno;

/// `getrandom(2)` into `buffer`, without flags: the bytes written.
///
/// Made through `syscall(2)` rather than glibc's `getrandom`: glibc 2.41
/// answers that from a state of its own in each thread, set up at its
/// first call -- two `mmap(2)` and two `sigprocmask(2)` -- which a
/// program drawing a few bytes once pays 20 us and 12 kB for, where the
/// call costs 1 us (measurement 0525).
pub(crate) fn getrandom(buffer: &mut [u8]) -> Result<usize, Errno> {
    let (pointer, length) = (buffer.as_mut_ptr(), buffer.len());
    // SAFETY: SC-3 -- the buffer and its length; no flag.
    let returned = unsafe { libc::syscall(libc::SYS_getrandom, pointer, length, 0_u32) };
    let written = usize::try_from(returned).map_err(|_| Errno::last())?;
    Ok(written.min(length))
}
