// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
mod debounce;
#[allow(clippy::module_inception)]
mod threads;

pub use debounce::Debounce;
pub use threads::*;
