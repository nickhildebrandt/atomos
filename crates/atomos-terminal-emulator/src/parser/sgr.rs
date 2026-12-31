// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/parser-sgr.hh, src/parser-decsgr.hh), by Christian
// Persch, under the LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as
// section 2 of the LGPL lets; the notice is in this crate's ATTRIBUTION.md;
// changed for atomos as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/parser-decsgr.hh`, `src/parser-sgr.hh`; translated
//! into Rust, the renditions VTE leaves undone not kept.
//!
//! The renditions of SGR (CSI Pm m, ECMA-48 section 8.3.117) and of
//! DECSGR (CSI ? Pm m) VTE carries out, by their numbers (VTE's
//! `VTE_SGR_*` and `VTE_DECSGR_*`). The renditions VTE knows and leaves
//! undone are not kept: of SGR the fonts 10 to 20, proportional spacing 26
//! and 50, framed and encircled 51, 52 and 54, the ideogram marks 60 to 65;
//! of DECSGR superscript and subscript 4, 5 and 24, transparency 8 and 28.

/// SGR 1: `SET_BOLD`.
pub const SET_BOLD: i32 = 1;

/// SGR 2: `SET_DIM`.
pub const SET_DIM: i32 = 2;

/// SGR 3: `SET_ITALIC`.
pub const SET_ITALIC: i32 = 3;

/// SGR 4: `SET_UNDERLINE`.
pub const SET_UNDERLINE: i32 = 4;

/// SGR 5: `SET_BLINK`.
pub const SET_BLINK: i32 = 5;

/// SGR 6: `SET_BLINK_RAPID`.
pub const SET_BLINK_RAPID: i32 = 6;

/// SGR 7: `SET_REVERSE`.
pub const SET_REVERSE: i32 = 7;

/// SGR 8: `SET_INVISIBLE`.
pub const SET_INVISIBLE: i32 = 8;

/// SGR 9: `SET_STRIKETHROUGH`.
pub const SET_STRIKETHROUGH: i32 = 9;

/// SGR 21: `SET_UNDERLINE_DOUBLE`.
pub const SET_UNDERLINE_DOUBLE: i32 = 21;

/// SGR 30: `SET_FORE_LEGACY_START`.
pub const SET_FORE_LEGACY_START: i32 = 30;

/// SGR 37: `SET_FORE_LEGACY_END`.
pub const SET_FORE_LEGACY_END: i32 = 37;

/// SGR 38: `SET_FORE_SPEC`.
pub const SET_FORE_SPEC: i32 = 38;

/// SGR 40: `SET_BACK_LEGACY_START`.
pub const SET_BACK_LEGACY_START: i32 = 40;

/// SGR 47: `SET_BACK_LEGACY_END`.
pub const SET_BACK_LEGACY_END: i32 = 47;

/// SGR 48: `SET_BACK_SPEC`.
pub const SET_BACK_SPEC: i32 = 48;

/// SGR 53: `SET_OVERLINE`.
pub const SET_OVERLINE: i32 = 53;

/// SGR 58: `SET_DECO_SPEC`.
pub const SET_DECO_SPEC: i32 = 58;

/// SGR 90: `SET_FORE_LEGACY_BRIGHT_START`.
pub const SET_FORE_LEGACY_BRIGHT_START: i32 = 90;

/// SGR 97: `SET_FORE_LEGACY_BRIGHT_END`.
pub const SET_FORE_LEGACY_BRIGHT_END: i32 = 97;

/// SGR 100: `SET_BACK_LEGACY_BRIGHT_START`.
pub const SET_BACK_LEGACY_BRIGHT_START: i32 = 100;

/// SGR 107: `SET_BACK_LEGACY_BRIGHT_END`.
pub const SET_BACK_LEGACY_BRIGHT_END: i32 = 107;

/// SGR 0: `RESET_ALL`.
pub const RESET_ALL: i32 = 0;

/// SGR 22: `RESET_BOLD_AND_DIM`.
pub const RESET_BOLD_AND_DIM: i32 = 22;

/// SGR 23: `RESET_ITALIC`.
pub const RESET_ITALIC: i32 = 23;

/// SGR 24: `RESET_UNDERLINE`.
pub const RESET_UNDERLINE: i32 = 24;

/// SGR 25: `RESET_BLINK`.
pub const RESET_BLINK: i32 = 25;

/// SGR 27: `RESET_REVERSE`.
pub const RESET_REVERSE: i32 = 27;

/// SGR 28: `RESET_INVISIBLE`.
pub const RESET_INVISIBLE: i32 = 28;

/// SGR 29: `RESET_STRIKETHROUGH`.
pub const RESET_STRIKETHROUGH: i32 = 29;

/// SGR 39: `RESET_FORE`.
pub const RESET_FORE: i32 = 39;

/// SGR 49: `RESET_BACK`.
pub const RESET_BACK: i32 = 49;

/// SGR 55: `RESET_OVERLINE`.
pub const RESET_OVERLINE: i32 = 55;

/// SGR 59: `RESET_DECO`.
pub const RESET_DECO: i32 = 59;

/// DECSGR 0: `RESET_ALL`.
pub const DEC_RESET_ALL: i32 = 0;

/// DECSGR 6: `SET_OVERLINE`.
pub const DEC_SET_OVERLINE: i32 = 6;

/// DECSGR 26: `RESET_OVERLINE`.
pub const DEC_RESET_OVERLINE: i32 = 26;
