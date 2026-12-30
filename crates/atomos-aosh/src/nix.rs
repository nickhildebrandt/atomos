// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/nix.rs`; kept as upstream wrote it.
//!
//! Safe wrappers around various libc functions that we might want to reuse across modules.

pub fn isatty(fd: i32) -> bool {
    // This returns false if the fd is valid but not a tty, or is invalid.
    // No place we currently call it really cares about the difference.
    (unsafe { libc::isatty(fd) }) == 1
}
