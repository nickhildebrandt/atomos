// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/threads/mod.rs`; its suppressed lint by atomos's
//! rules.
//!
//! The Shell's threads: which thread is the main one, the pool of background
//! threads, and the debouncer that runs one request at a time on them.

mod debounce;
#[expect(
    clippy::module_inception,
    reason = "upstream's layout kept: `threads/threads.rs` holds the pool and the thread checks, `threads/debounce.rs` beside it, so each file still answers to its upstream file by name"
)]
mod threads;

pub use debounce::Debounce;
pub use threads::*;
