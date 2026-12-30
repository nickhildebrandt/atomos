// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
// A module concerned with the exec side of fork/exec.
// This concerns posix_spawn support, and async-signal
// safe code which happens in between fork and exec.
//! Follows `fish-shell`: `src/fork_exec/mod.rs`; the Android shell path and the
//! `posix_spawn` gate cut.

pub mod flog_safe;
pub mod postfork;
pub mod spawn;
use crate::proc::Job;
use libc::{SIGINT, SIGQUIT};

/// Get the list of signals which should be blocked for a given job.
/// Return true if at least one signal was set.
pub fn blocked_signals_for_job(job: &Job, sigmask: &mut libc::sigset_t) -> bool {
    // Block some signals in background jobs for which job control is turned off
    // (fish-shell issue 6828).
    if !job.is_foreground() && !job.wants_job_control() {
        unsafe {
            libc::sigaddset(sigmask, SIGINT);
            libc::sigaddset(sigmask, SIGQUIT);
        }
        return true;
    }
    false
}

// Bravely define _PATH_BSHELL.
// NOTE: this is currently duplicated in __fish_posix_shell.
pub static PATH_BSHELL: &[u8] = b"/bin/sh\0";
