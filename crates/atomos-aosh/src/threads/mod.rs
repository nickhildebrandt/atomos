// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/threads/mod.rs`; kept as upstream wrote it.

mod debounce;
#[allow(clippy::module_inception)]
mod threads;

pub use debounce::Debounce;
pub use threads::*;
