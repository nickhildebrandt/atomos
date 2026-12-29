// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
mod history_search;

mod input;
pub mod iothreads;
#[allow(clippy::module_inception)]
mod reader;

mod word_motion;

pub use reader::*;
