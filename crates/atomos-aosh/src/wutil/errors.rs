// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/wutil/errors.rs`; its documentation and derive
//! order by atomos's rules.

/// Why a number could not be read from a wide string: what the Shell's
/// readers of integers and floating point numbers (`wcstoi`, `wcstod`)
/// return when they refuse their input.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Error {
    /// The value does not fit the type asked for.
    Overflow,

    /// The input held nothing but white space, or nothing at all.
    Empty,

    /// The input held a character that is no part of a number. A reader that
    /// stops at the first such character returns what it read instead.
    InvalidChar,
}
