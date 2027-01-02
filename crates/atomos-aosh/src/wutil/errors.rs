// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/wutil/errors.rs`; kept as upstream wrote it.

#[derive(Debug, Copy, Clone, PartialEq)]
pub enum Error {
    // The value overflowed.
    Overflow,

    // The input string was empty.
    Empty,

    // The input string contained an invalid char.
    // Note this may not be returned for conversions which stop at invalid chars.
    InvalidChar,
}
