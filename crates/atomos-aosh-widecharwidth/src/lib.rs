// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/widecharwidth/src/lib.rs`; kept as upstream
//! wrote it.

#![allow(warnings, clippy::all)]

#[rustfmt::skip]
mod widechar_width;

pub use widechar_width::*;
